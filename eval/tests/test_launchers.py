"""Bash convenience entry points and safe .env loading; never calls a paid API."""
from __future__ import annotations

import os
import subprocess
import sys

import pytest

from eval.core.common import ROOT
from eval.core.environment import load_environment
from eval.core.configuration import load_config, public_config
from eval.core.cli import main


@pytest.mark.parametrize('local_defaults', [False, True])
def test_defaults_work_with_only_the_release_template(tmp_path, monkeypatch, local_defaults):
    from eval.core import configuration
    directory = tmp_path / 'eval/configs'
    directory.mkdir(parents=True)
    template = (ROOT / 'eval/configs/default.example.yaml').read_text()
    (directory / 'default.example.yaml').write_text(template)
    if local_defaults:
        (directory / 'default.yaml').write_text(template.replace('YOUR_MODEL_NAME', 'local-model'))
    monkeypatch.setattr(configuration, 'ROOT', tmp_path)
    monkeypatch.setenv('RTLBENCH_EVAL_ENV_FILE', str(tmp_path / 'missing-env'))
    config = configuration.load_config(environment_overrides=False)
    assert config['llm']['model'] == ('local-model' if local_defaults else 'YOUR_MODEL_NAME')
    assert config['dataset'] == str(tmp_path / 'data/SecRTL-Bench_Data')


def test_dotenv_parsing_and_exported_values_take_precedence(tmp_path):
    path = tmp_path / '.env'
    path.write_text('''# local settings
export RTLBENCH_API_KEY="local # key" # comment
RTLBENCH_MODEL='model name'
RTLBENCH_BASE_URL=https://example.test/v1
EMPTY=
''')
    env = {'RTLBENCH_API_KEY': 'already-exported'}
    load_environment(path, env)
    assert env['RTLBENCH_API_KEY'] == 'already-exported'
    assert env['RTLBENCH_MODEL'] == 'model name'
    assert env['RTLBENCH_BASE_URL'] == 'https://example.test/v1'
    assert env['EMPTY'] == ''


def test_dotenv_never_expands_or_executes_values(tmp_path):
    sentinel = tmp_path / 'unexpected'
    path = tmp_path / '.env'
    path.write_text(f'RTLBENCH_API_KEY="$(touch {sentinel})"\nOTHER="$HOME"\n')
    env = {}
    load_environment(path, env)
    assert not sentinel.exists()
    assert env['RTLBENCH_API_KEY'] == f'$(touch {sentinel})'
    assert env['OTHER'] == '$HOME'


@pytest.mark.parametrize('line', ['SECRET_NO_EQUALS', 'RTLBENCH_API_KEY="SECRET',
                                   'RTLBENCH_API_KEY=SECRET KEY'])
def test_malformed_dotenv_errors_do_not_echo_values(tmp_path, line):
    path = tmp_path / '.env'
    path.write_text(line)
    with pytest.raises(ValueError) as exc:
        load_environment(path, {})
    assert 'line 1' in str(exc.value)
    assert 'SECRET' not in str(exc.value)


def test_missing_dotenv_is_optional(tmp_path):
    env = {}
    load_environment(tmp_path / 'missing', env)
    assert env == {}


def test_env_file_model_url_overrides_yaml_and_cli_overrides_environment(tmp_path, monkeypatch):
    env_file = tmp_path / '.env'
    env_file.write_text('RTLBENCH_API_KEY=SECRET_LOCAL_KEY\nRTLBENCH_MODEL=env-model\n'
                        'RTLBENCH_BASE_URL=https://env.example/v1\n')
    monkeypatch.setenv('RTLBENCH_EVAL_ENV_FILE', str(env_file))
    for name in ('RTLBENCH_API_KEY', 'RTLBENCH_MODEL', 'RTLBENCH_BASE_URL'):
        monkeypatch.delenv(name, raising=False)
    yaml = tmp_path / 'config.yaml'
    yaml.write_text('llm:\n  model: yaml-model\n  base_url: https://yaml.example/v1\n')
    config = load_config(yaml)
    assert config['llm']['model'] == 'env-model'
    assert config['llm']['base_url'] == 'https://env.example/v1'
    assert os.environ['RTLBENCH_API_KEY'] == 'SECRET_LOCAL_KEY'
    assert 'SECRET_LOCAL_KEY' not in str(public_config(config))
    captured = {}
    def fake_run(config, *args, **kwargs):
        captured.update(config)
        return tmp_path
    monkeypatch.setattr('eval.core.cli.run', fake_run)
    assert main(['run', '--task', 'detection', '--dry-run', '--config', str(yaml),
                 '--model', 'cli-model', '--base-url', 'https://cli.example/v1']) == 0
    assert captured['llm']['model'] == 'cli-model'
    assert captured['llm']['base_url'] == 'https://cli.example/v1'


@pytest.mark.parametrize('script', [
    'run_detection.sh', 'run_localization.sh', 'run_repair.sh', 'run_end_to_end.sh',
    'run_all.sh', 'evaluate.sh', 'summarize.sh', 'list_samples.sh',
    'prepare_requirements.sh', 'run_batch.sh',
])
def test_bash_launchers_accept_arguments_from_other_working_directories(tmp_path, script):
    env = {**os.environ, 'RTLBENCH_PYTHON': sys.executable}
    completed = subprocess.run(['bash', str(ROOT / 'eval' / script), '--help'],
                               cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    assert completed.returncode == 0, completed.stderr
    assert 'usage:' in completed.stdout


def test_bash_launcher_preserves_arguments_and_exit_code(tmp_path):
    executable = tmp_path / 'python with spaces'
    executable.write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$PWD" "$@"\nexit 17\n')
    executable.chmod(0o755)
    completed = subprocess.run(
        ['bash', str(ROOT / 'eval/run_repair.sh'), '--output', 'path with spaces',
         '--level', 'R0'], cwd=tmp_path,
        env={**os.environ, 'RTLBENCH_PYTHON': str(executable)},
        capture_output=True, text=True, timeout=30)
    assert completed.returncode == 17
    assert completed.stdout.splitlines() == [
        str(ROOT), '-m', 'eval.core.cli', 'run', '--task', 'repair',
        '--output', 'path with spaces', '--level', 'R0']
