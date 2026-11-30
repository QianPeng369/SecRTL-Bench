"""Actual Slang/Yosys elaboration with conservative bit/cell dependencies."""
from __future__ import annotations

import json
import os
from pathlib import Path
import re

from rtlbench.utils.build import top_parameters
from rtlbench.utils.eda import execute


def _quote(value) -> str:
    value = str(value)
    if any(c in value for c in '\n\r\0;'):
        raise ValueError('Unsafe Yosys token')
    return '"' + value.replace('\\', '\\\\').replace('"', '\\"') + '"'


def parse_elaborated(data: dict, root: Path, build: dict) -> dict:
    graph = {'ast_nodes': [], 'modules': [], 'ports': [], 'registers': [],
             'assignments': [], 'data_dependencies': [], 'control_dependencies': [],
             'sequential_dependencies': [], 'cells': [], 'top_module': build['top_module'],
             'frontend': 'yosys_slang_json', 'limitations': [
                 'Elaborated bit/cell edges are conservative dependencies, not causal or security proofs.',
                 'Slang lowering may flatten hierarchy; this is not a full source AST or control-dependence graph.',
             ]}

    def span(attributes):
        text = str(attributes.get('src', '')).split('|')[0].strip()
        match = re.match(r'(.+):(\d+)(?:\.\d+)?(?:-.*)?$', text)
        if not match:
            return None, 0
        path = Path(match[1])
        try:
            name = path.resolve().relative_to(root).as_posix() if path.is_absolute() else path.as_posix()
        except ValueError:
            return None, 0
        if name not in build['compile_files'] + build['header_files']:
            return None, 0
        return name, int(match[2])

    for module, content in data.get('modules', {}).items():
        filename, line = span(content.get('attributes', {}))
        graph['modules'].append({'name': module, 'file': filename, 'line': line})
        for name, port in content.get('ports', {}).items():
            graph['ports'].append({'name': name, 'module': module,
                                   'direction': port['direction'], 'width': len(port['bits']),
                                   'file': filename, 'line': line})
        state_bits = set()
        for name, cell in content.get('cells', {}).items():
            cell_file, cell_line = span(cell.get('attributes', {}))
            graph['cells'].append({'name': name, 'module': module, 'type': cell['type'],
                                   'file': cell_file, 'line': cell_line})
            directions = cell.get('port_directions', {})
            connections = cell.get('connections', {})
            inputs = {bit for port, bits in connections.items()
                      if directions.get(port) in {'input', 'inout'}
                      for bit in bits if isinstance(bit, int)}
            outputs = {bit for port, bits in connections.items()
                       if directions.get(port) in {'output', 'inout'}
                       for bit in bits if isinstance(bit, int)}
            cell_id = f'{module}/cell/{name}'
            for bit in sorted(inputs):
                graph['data_dependencies'].append({'source': f'{module}/bit/{bit}',
                                                   'target': cell_id, 'kind': 'cell_input'})
            for bit in sorted(outputs):
                graph['data_dependencies'].append({'source': cell_id,
                                                   'target': f'{module}/bit/{bit}', 'kind': 'cell_output'})
            if re.search(r'(dff|latch)', cell['type'], re.IGNORECASE):
                state_bits.update(connections.get('Q', []))
        for name, net in content.get('netnames', {}).items():
            if not state_bits.intersection(net['bits']):
                continue
            net_file, net_line = span(net.get('attributes', {}))
            if net_file and net_line > 0:
                graph['registers'].append({'name': name, 'module': module, 'kind': 'state_net',
                                           'file': net_file, 'line': net_line})
    if not graph['modules']:
        raise ValueError('Slang elaboration produced no modules')
    return graph


def analyze_slang(root: Path, build: dict, executable: Path, logs: Path, *, timeout=60) -> dict:
    logs.mkdir(parents=True, exist_ok=True)
    units = build['yosys']['read_units']
    macro_sets = {tuple(unit['defines']) for unit in units}
    if len(macro_sets) != 1:
        raise ValueError('Slang per-unit macro differences require explicit compilation-unit support')
    args = ['read_slang', '--top', build['top_module']]
    metadata = build['yosys']
    if '--single-unit' in str(metadata.get('frontend', '')) + str(metadata.get('script', '')):
        args.append('--single-unit')
    if '--ignore-assertions' in str(metadata.get('script', '')):
        args.append('--ignore-assertions')
    for value in units[0]['defines']:
        args += ['-D', value]
    includes = list(dict.fromkeys(name for unit in units for name in unit['include_dirs']))
    for name in includes:
        args += ['-I', str(root / name)]
    for value in top_parameters(build, 'yosys'):
        args += ['-G', value]
    # Keep the exact compile order instead of importing archived absolute commands.
    args += [str(root / name) for name in build['compile_files']]
    output = logs.resolve() / 'elaborated.json'
    # The plugin receives inline Yosys quotes literally. Slang's command-file
    # lexer handles quoting itself, including filenames and string parameters.
    command_file = logs.resolve() / 'slang.args'
    command_file.write_text('\n'.join(_quote(value) for value in args[1:]) + '\n')
    relative_command = os.path.relpath(command_file, root)
    if any(char.isspace() for char in relative_command) or any(char in relative_command for char in ';"'):
        raise ValueError('Slang command-file path must not contain whitespace or script separators')
    script = 'read_slang -f ' + relative_command
    script += '\nhierarchy -check -top ' + build['top_module']
    script += '\nproc\nwrite_json ' + _quote(output)
    run = execute([str(executable), '-Q', '-T', '-m', 'slang', '-p', script], root, logs, timeout=timeout)
    if run['execution_status'] != 'completed':
        raise RuntimeError('slang_elaboration_failed; see ' + str(logs))
    graph = parse_elaborated(json.loads(output.read_text()), root, build)
    graph['tool_run'] = run
    return graph
