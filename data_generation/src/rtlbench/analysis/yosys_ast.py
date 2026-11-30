"""Yosys source AST extraction. Dependencies are conservative syntactic edges."""
from __future__ import annotations

import re
from pathlib import Path

from ..utils.eda import execute
from ..utils.build import normalize_build

_NODE = re.compile(r'^(\s*)(AST_\w+) <(.+):(\d+)\.(\d+)-(\d+)\.(\d+)> (.*)$')


def parse_ast(text: str, root: Path) -> dict:
    nodes, stack = [], []
    for line in text.splitlines():
        match = _NODE.match(line)
        if not match:
            continue
        indent, kind, filename, first, column, last, endcol, detail = match.groups()
        depth = len(indent)
        while stack and stack[-1][0] >= depth:
            stack.pop()
        symbol = re.search(r"str='([^']*)'", detail)
        path = Path(filename)
        if path.is_absolute():
            try:
                filename = path.relative_to(root).as_posix()
            except ValueError:
                filename = None
        node = {'id': len(nodes), 'kind': kind, 'symbol': symbol[1].lstrip('\\') if symbol else None,
                'file': filename, 'line': int(first), 'start_line': int(first), 'end_line': int(last),
                'start_column': int(column), 'end_column': int(endcol),
                'parent': stack[-1][1] if stack else None, 'children': [], 'detail': detail}
        if node['parent'] is not None:
            nodes[node['parent']]['children'].append(node['id'])
        nodes.append(node)
        ancestor_id = node['parent']
        node['module'] = node['symbol'] if kind == 'AST_MODULE' else None
        while ancestor_id is not None and node['module'] is None:
            ancestor = nodes[ancestor_id]
            if ancestor['kind'] == 'AST_MODULE':
                node['module'] = ancestor['symbol']
            ancestor_id = ancestor['parent']
        stack.append((depth, node['id']))

    def identifiers(index):
        n = nodes[index]
        result = {n['symbol']} if n['kind'] == 'AST_IDENTIFIER' and n['symbol'] else set()
        for child in n['children']:
            result.update(identifiers(child))
        return result

    data, control, sequential, assignments = [], [], [], []
    for n in nodes:
        if n['kind'] not in {'AST_ASSIGN', 'AST_ASSIGN_EQ', 'AST_ASSIGN_LE'} or len(n['children']) < 2:
            continue
        targets = identifiers(n['children'][0])
        sources = set().union(*(identifiers(c) for c in n['children'][1:]))
        assignments.append({'lhs': sorted(targets), 'rhs': sorted(sources), 'file': n['file'], 'line': n['line'], 'ast_id': n['id']})
        for target in sorted(targets):
            for source in sorted(sources):
                data.append({'source': source, 'target': target, 'module': n['module'], 'ast_id': n['id'], 'kind': 'syntactic_data'})
        parent = n['parent']
        while parent is not None:
            ancestor = nodes[parent]
            if ancestor['kind'] in {'AST_CASE', 'AST_COND'} and ancestor['children']:
                for source in sorted(identifiers(ancestor['children'][0])):
                    for target in sorted(targets):
                        control.append({'source': source, 'target': target, 'module': n['module'], 'ast_id': n['id'], 'condition_ast_id': parent})
            if ancestor['kind'] == 'AST_ALWAYS':
                for child in ancestor['children']:
                    if nodes[child]['kind'] in {'AST_POSEDGE', 'AST_NEGEDGE'}:
                        for source in sorted(identifiers(child)):
                            for target in sorted(targets):
                                sequential.append({'source': source, 'target': target, 'module': n['module'], 'event': nodes[child]['kind'], 'ast_id': n['id']})
            parent = ancestor['parent']
    wires = [n for n in nodes if n['kind'] == 'AST_WIRE']
    return {'ast_nodes': nodes,
            'modules': [{'name': n['symbol'], 'file': n['file'], 'line': n['line']} for n in nodes if n['kind'] == 'AST_MODULE'],
            'ports': [{'name': n['symbol'], 'file': n['file'], 'line': n['line'],
                       'direction': 'input' if ' input ' in ' ' + n['detail'] + ' ' else 'output'}
                      for n in wires if re.search(r'\b(input|output)\b', n['detail'])],
            'registers': [{'name': n['symbol'], 'file': n['file'], 'line': n['line'], 'kind': 'reg'}
                          for n in wires if re.search(r'\breg\b', n['detail']) and n['line'] > 0],
            'assignments': assignments, 'data_dependencies': data, 'control_dependencies': control,
            'sequential_dependencies': sequential,
            'limitations': ['AST dependencies are syntactic overapproximations, not causal or information-flow proofs.',
                            'Edges are module-local; hierarchical paths, bit slices and cycle-accurate NBA ordering are not resolved.']}


def analyze_yosys(root: Path, build: dict, executable: Path, logs: Path, *, timeout=60) -> dict:
    root = root.resolve()
    if 'compile_files' not in build:
        # The original AST API also accepts a declaration containing only read_units.
        files = [name for unit in build.get('yosys', {}).get('read_units', []) for name in unit['files']]
        build = dict(build, compile_files=list(dict.fromkeys(files)))
    build = normalize_build(build)
    if 'slang' in str(build['yosys'].get('frontend', '')).lower() or build['yosys']['parameter_overrides']:
        from .slang_graph import analyze_slang
        return analyze_slang(root, build, executable, logs, timeout=timeout)
    def quote(value):
        if any(c in str(value) for c in '\n\r;"'):
            raise ValueError('Unsafe Yosys script token')
        return '"' + str(value) + '"'
    lines = []
    for unit in build['yosys']['read_units']:
        args = ['read_verilog', '-dump_ast2', '-no_dump_ptr']
        args += unit.get('flags', [])
        args += ['-I' + str(root / p) for p in unit['include_dirs']]
        args += ['-D' + d for d in unit.get('defines', [])]
        args += [str(root / p) for p in unit['files']]
        lines.append(' '.join(a if a.startswith('-') or i == 0 else quote(a)
                              for i, a in enumerate(args)))
    if build['yosys'].get('parameter_overrides'):
        raise ValueError('Parameterized source AST extraction is not supported yet')
    if not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_$]*', build['top_module']):
        raise ValueError('Unsupported top identifier')
    lines.append('hierarchy -check -top ' + build['top_module'])
    run = execute([str(executable), '-Q', '-T', '-p', '\n'.join(lines)], root, logs, timeout=timeout)
    if run['execution_status'] != 'completed':
        raise RuntimeError('yosys_ast_execution_failed; see ' + str(logs))
    graph = parse_ast(Path(run['stdout']).read_text(), root)
    if not graph['ast_nodes']:
        raise RuntimeError('yosys_ast_missing')
    graph.update(top_module=build['top_module'], frontend='yosys_ast2', tool_run=run)
    return graph
