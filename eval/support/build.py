"""Normalize corpus build declarations without replaying archived commands."""
from __future__ import annotations

from copy import deepcopy
from pathlib import PurePosixPath
import re


IDENTIFIER = re.compile(r'^[A-Za-z_$][A-Za-z0-9_$]*$')


def _strings(value, label: str) -> list[str]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item or any(c in item for c in '\n\r\0')
        for item in value
    ):
        raise ValueError(f'{label} must be a list of nonempty strings')
    return list(value)


def _paths(value, label: str) -> list[str]:
    names = _strings(value, label)
    for name in names:
        path = PurePosixPath(name)
        if path.is_absolute() or '..' in path.parts or '\\' in name:
            raise ValueError(f'{label} contains an unsafe relative path')
    return names


def assignments(value, label: str) -> list[str]:
    """Accept ordered name=value lists and scalar-valued mappings."""
    if isinstance(value, dict):
        result = []
        for name, item in value.items():
            if not isinstance(name, str) or not name:
                raise ValueError(f'{label} contains an invalid name')
            if isinstance(item, (dict, list)) or item is None:
                raise ValueError(f'{label} requires scalar values')
            if isinstance(item, bool):
                item = int(item)
            result.append(f'{name}={item}')
    else:
        result = _strings(value, label)
    for item in result:
        name, separator, expression = item.partition('=')
        if (not separator or not expression or any(c in item for c in '\n\r\0')
                or any(not IDENTIFIER.fullmatch(part) for part in name.split('.'))):
            raise ValueError(f'{label} contains an invalid assignment')
    return result


def defines(value) -> list[str]:
    if isinstance(value, dict):
        result = []
        for name, item in value.items():
            if not isinstance(name, str) or not IDENTIFIER.fullmatch(name):
                raise ValueError('Invalid macro name')
            if item is None:
                result.append(name)
            elif isinstance(item, (dict, list)):
                raise ValueError('Macro values must be scalar')
            else:
                result.append(f'{name}={int(item) if isinstance(item, bool) else item}')
    else:
        result = _strings(value, 'defines')
    for item in result:
        if not IDENTIFIER.fullmatch(item.partition('=')[0]) or any(c in item for c in '\n\r\0'):
            raise ValueError('Invalid macro definition')
    return result


def normalize_build(value: dict) -> dict:
    if not isinstance(value, dict):
        raise TypeError('Build declaration must be an object')
    build = deepcopy(value)
    top = build.get('top_module')
    if not isinstance(top, str) or not IDENTIFIER.fullmatch(top):
        raise ValueError('Invalid build top_module')
    files = _paths(build.get('compile_files', []), 'compile_files')
    if not files or len(set(files)) != len(files):
        raise ValueError('Compile files must be nonempty and unique')
    build['compile_files'] = files
    for key in ('header_files', 'resources', 'include_dirs'):
        build[key] = _paths(build.get(key, []), key)
    if build.get('working_directory', '.') != '.':
        raise ValueError('Only workspace-relative working_directory is supported')
    sv = 'SystemVerilog' in build.get('languages', []) or any(name.endswith('.sv') for name in files)
    for backend in ('iverilog', 'verilator'):
        options = build.setdefault(backend, {})
        if not isinstance(options, dict):
            raise ValueError(f'{backend} options must be an object')
        options.pop('command', None)
        options['defines'] = defines(options.get('defines', build['iverilog'].get('defines', [])))
        options['parameter_overrides'] = assignments(
            options.get('parameter_overrides', build['iverilog'].get('parameter_overrides', [])),
            f'{backend} parameter_overrides',
        )
        flags = _strings(options.get('extra_flags', []), f'{backend} extra_flags')
        # -tnull is an archived syntax probe, never an executable simulation.
        options['extra_flags'] = [flag for flag in flags if flag != '-tnull']
    build['iverilog'].setdefault('language_mode', '2012' if sv else '2005')
    yosys = build.setdefault('yosys', {})
    if not isinstance(yosys, dict):
        raise ValueError('Yosys options must be an object')
    yosys['defines'] = defines(yosys.get('defines', build['iverilog']['defines']))
    yosys['parameter_overrides'] = assignments(yosys.get('parameter_overrides', []), 'Yosys parameter_overrides')
    units = yosys.get('read_units')
    if not units:
        units = [{'files': files, 'defines': yosys['defines'],
                  'flags': ['-sv'] if sv else [], 'include_dirs': build['include_dirs']}]
    if not isinstance(units, list):
        raise ValueError('Yosys read_units must be a list')
    normalized_units = []
    for unit in units:
        if not isinstance(unit, dict):
            raise ValueError('Yosys read unit must be an object')
        unit_files = _paths(unit.get('files', []), 'Yosys unit files')
        if not unit_files or not set(unit_files).issubset(files):
            raise ValueError('Yosys units must use declared compile files')
        normalized_units.append({
            'files': unit_files,
            'defines': defines(unit.get('defines', yosys['defines'])),
            'include_dirs': _paths(unit.get('include_dirs', build['include_dirs']), 'Yosys include_dirs'),
            'flags': _strings(unit.get('flags', ['-sv'] if sv else []), 'Yosys flags'),
        })
    if {name for unit in normalized_units for name in unit['files']} != set(files):
        raise ValueError('Yosys units do not cover the declared compile files')
    yosys['read_units'] = normalized_units
    return build


def select_backend(build: dict, requested: str = 'auto') -> str:
    backend = build.get('simulation_backend', requested) if requested == 'auto' else requested
    if backend == 'auto':
        options = build.get('iverilog', {})
        slang = 'slang' in str(build.get('yosys', {}).get('frontend', '')).lower()
        backend = 'verilator' if (options.get('used_for_acceptance') is False
                                  or options.get('admission_check') is False or slang) else 'iverilog'
    if backend not in {'iverilog', 'verilator'}:
        raise ValueError('Backend must be auto, iverilog or verilator')
    return backend


def top_parameters(build: dict, backend: str, *, simulation: bool = False) -> list[str]:
    """Verilator and Slang -G apply to the selected top, not nested DUTs."""
    result = []
    for value in build[backend]['parameter_overrides']:
        name, expression = value.split('=', 1)
        if '.' in name:
            module, name = name.rsplit('.', 1)
            if module != build['top_module']:
                raise ValueError('Non-top parameter override requires a parameterized testbench')
        result.append(f'{name}={expression}')
    if simulation and result and build.get('dut_top_module', build['top_module']) != build['top_module']:
        raise ValueError('DUT parameter overrides require a parameterized testbench')
    return result
