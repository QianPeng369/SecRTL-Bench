"""Conservative source-level RTL hierarchy extraction.

The prepared Yosys AST records modules and ports but does not expose source
module instantiations.  Slang elaboration does expose cells when available, but
many prepared baselines use the AST fallback.  This module supplies a bounded,
source-grounded hierarchy view for A1/A2/A4/A5 and for deterministic complexity
labeling.  It never claims to resolve generate-block, interface, or macro
elaboration; uncertain connections are marked as inferred or unresolved.
"""
from __future__ import annotations

import re
from pathlib import Path

from rtlbench.utils.hdl import strip_verilog_comments

_MODULE = re.compile(r'\bmodule\s+([A-Za-z_$][\w$]*)')
_ENDMODULE = re.compile(r'\bendmodule\b')
_IDENT = r'[A-Za-z_$][\w$]*'
_INSTANCE = re.compile(
    rf'''(?mx)
    ^[ \t]*(?P<child>{_IDENT})
    (?:\s*\#\s*\((?P<params>[^;]*?)\))?
    \s+(?P<instance>{_IDENT})
    \s*(?:\[[^\]]*\]\s*)?
    \((?P<connections>[^;]*?)\)\s*;
    ''')
_SIMPLE_INSTANCE = re.compile(
    rf'(?mx)^[ \t]*(?P<child>{_IDENT})\s+(?P<instance>{_IDENT})\s*;')
_KEYWORDS = {
    'always', 'always_comb', 'always_ff', 'always_latch', 'assign', 'begin',
    'case', 'casex', 'casez', 'else', 'end', 'endcase', 'endfunction',
    'endgenerate', 'endmodule', 'endtask', 'for', 'forever', 'function',
    'generate', 'if', 'initial', 'input', 'inout', 'integer', 'logic',
    'module', 'output', 'parameter', 'reg', 'repeat', 'return', 'task',
    'typedef', 'wire', 'localparam', 'genvar', 'import', 'export', 'class',
    'struct', 'enum', 'package', 'covergroup', 'property', 'sequence',
}


def _module_spans(text: str) -> list[dict]:
    spans = []
    for match in _MODULE.finditer(text):
        name = match.group(1)
        end = _ENDMODULE.search(text, match.end())
        if end is None:
            continue
        start_line = text[:match.start()].count('\n') + 1
        end_line = text[:end.end()].count('\n') + 1
        spans.append({'name': name, 'start': match.start(), 'end': end.end(),
                      'start_line': start_line, 'end_line': end_line})
    return spans


def _connections(text: str) -> dict:
    """Return named and positional connections without evaluating expressions."""
    named = {}
    positional = []
    for match in re.finditer(rf'\.({_IDENT})\s*\(([^()]*)\)', text):
        named[match.group(1)] = ' '.join(match.group(2).split())
    # Positional expressions are comma-separated at the top level.  Nested
    # parentheses are uncommon in instance connections but can occur for
    # concatenations; split conservatively and mark the whole list inferred.
    depth = 0
    current = []
    for char in text:
        if char == '(':
            depth += 1
        elif char == ')':
            depth = max(0, depth - 1)
        if char == ',' and depth == 0:
            positional.append(' '.join(''.join(current).split()))
            current = []
        else:
            current.append(char)
    if current:
        value = ' '.join(''.join(current).split())
        if value:
            positional.append(value)
    return {'named': named, 'positional': positional}


def _instance_records(body: str, module: str, file: str, line_offset: int,
                      known: set[str]) -> tuple[list[dict], list[dict]]:
    found, unresolved = [], []
    for pattern in (_INSTANCE, _SIMPLE_INSTANCE):
        for match in pattern.finditer(body):
            child = match.group('child')
            instance = match.group('instance')
            if child in _KEYWORDS or instance in _KEYWORDS:
                continue
            # A simple identifier followed by a parenthesis is generally a
            # function/task call, not an instance, unless the identifier names a
            # known module.
            if pattern is _SIMPLE_INSTANCE and child not in known:
                continue
            line = line_offset + body[:match.start()].count('\n')
            record = {
                'parent': module, 'child': child, 'instance': instance,
                'file': file, 'line': line,
                'parameters': ' '.join((match.groupdict().get('params') or '').split()),
                'connections': _connections(match.groupdict().get('connections') or ''),
                'confidence': 'supported' if child in known else 'inferred',
            }
            (found if child in known else unresolved).append(record)
    # De-duplicate a record matched by both the parameterized and simple regex.
    unique = {}
    for record in found + unresolved:
        key = (record['parent'], record['child'], record['instance'], record['file'],
               record['line'])
        unique.setdefault(key, record)
    values = list(unique.values())
    return ([r for r in values if r['confidence'] == 'supported'],
            [r for r in values if r['confidence'] == 'inferred'])


def analyze_hierarchy(root: Path, build: dict) -> dict:
    """Build a conservative module/instance graph from declared source files.

    ``supported`` edges require both a source module definition and a parsed
    instantiation.  ``inferred`` edges are kept visible but are not used as proof
    of a cross-module path.  Package and header files are not treated as modules.
    """
    root = Path(root).resolve()
    files = list(dict.fromkeys(build.get('compile_files', [])))
    modules: list[dict] = []
    bodies: list[dict] = []
    for name in files:
        path = root / name
        if not path.is_file():
            continue
        text = strip_verilog_comments(path.read_text(errors='replace'))
        spans = _module_spans(text)
        for span in spans:
            modules.append({'name': span['name'], 'file': name,
                            'line': span['start_line'], 'end_line': span['end_line']})
            bodies.append({'name': span['name'], 'file': name,
                           'body': text[span['start']:span['end']],
                           'line_offset': span['start_line']})
    known = {m['name'] for m in modules}
    instances, unresolved = [], []
    for body in bodies:
        supported, inferred = _instance_records(
            body['body'], body['name'], body['file'], body['line_offset'], known)
        instances.extend(supported)
        unresolved.extend(inferred)
    # A module can be defined in one file and instantiated in another; the graph
    # is intentionally source-level and does not flatten parameter/generate
    # instances.  Keep one edge per distinct parent/child pair but retain
    # instance sites for localization and complexity evidence.
    edges = {}
    for record in instances:
        key = (record['parent'], record['child'])
        edge = edges.setdefault(key, {
            'parent': record['parent'], 'child': record['child'],
            'instances': [], 'files': sorted({record['file']}),
            'confidence': 'supported',
        })
        edge['instances'].append({key: record[key] for key in
                                  ('instance', 'file', 'line', 'parameters', 'connections')})
        edge['files'] = sorted(set(edge['files']) | {record['file']})
    module_files = {}
    file_modules = {}
    for module in modules:
        module_files.setdefault(module['name'], []).append(module['file'])
        file_modules.setdefault(module['file'], []).append(module['name'])
    top = build.get('top_module')
    reachable = set()
    if top in known:
        stack = [top]
        while stack:
            parent = stack.pop()
            if parent in reachable:
                continue
            reachable.add(parent)
            stack.extend(edge['child'] for edge in edges.values()
                         if edge['parent'] == parent)
    return {
        'top_module': top,
        'modules': modules,
        'module_files': module_files,
        'file_modules': file_modules,
        'edges': list(edges.values()),
        'instances': instances,
        'unresolved_instances': unresolved,
        'reachable_modules': sorted(reachable),
        'confidence': 'supported' if top in known and not unresolved else 'inferred',
        'limitations': [
            'Source-level hierarchy only; generate blocks, interfaces, macros and '
            'parameter-dependent instances may be unresolved.',
            'Supported edges do not prove security impact or dynamic propagation.',
            'Package/header files are excluded from module counts.',
        ],
    }


def module_for_line(hierarchy: dict, file: str, line: int) -> str | None:
    """Return the innermost module definition containing a source line."""
    candidates = [m for m in hierarchy.get('modules', [])
                  if m.get('file') == file
                  and m.get('line', 0) <= line <= m.get('end_line', 0)]
    if not candidates:
        return None
    return max(candidates, key=lambda m: (m.get('line', 0), -m.get('end_line', 0)))['name']
