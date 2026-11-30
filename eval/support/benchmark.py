"""Validate released capsules and build the model-visible build declaration."""
from pathlib import Path
import json
from eval.support.files import contained, sha256
from eval.support.build import normalize_build, select_backend
from eval.support.package import verify_package
from eval.support.worker import _hash_input_tree


def _read(path: Path) -> dict:
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise ValueError(f'Expected JSON object: {path.name}')
    return value


def portable_build(build: dict) -> dict:
    """Preserve executable options without archived commands or host tool paths."""
    value = {k: build[k] for k in ('top_module', 'compile_files', 'header_files', 'include_dirs',
                                   'resources', 'languages', 'parameters') if k in build}
    if isinstance(value.get('parameters'), dict):
        value['parameters'] = {k: v for k, v in value['parameters'].items()
                               if k != 'generator_environment'}
    value['simulation_backend'] = select_backend(build)
    value['working_directory'] = '.'
    for backend in ('iverilog', 'verilator'):
        value[backend] = {k: v for k, v in build[backend].items()
                          if k in {'defines', 'parameter_overrides', 'language_mode', 'extra_flags'}}
    return normalize_build(value)


def validate_sample(sample_dir: Path) -> dict:
    manifest = _read(sample_dir / 'manifest.json')
    if manifest.get('format_version') != 2:
        raise ValueError('Unsupported sample manifest')
    for name, value in manifest['files'].items():
        if sha256(contained(sample_dir, name)) != value:
            raise ValueError(f'Sample artifact changed: {name}')
    verify_package(sample_dir / 'verification', manifest['package_revision'])
    build = normalize_build(_read(sample_dir / 'build.json'))
    if _hash_input_tree(sample_dir, build) != manifest['variants']['V']:
        raise ValueError('Sample V differs from its validated identity')
    return manifest
