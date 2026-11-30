import json
from pathlib import Path

from rtlbench.schemas import RunResult
from rtlbench.dataset.corpus import contained
from rtlbench.utils.eda import execute
from rtlbench.utils.eda import compile_simulation


def _unique_fields(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('Duplicate result field')
        value[key] = item
    return value


def _failure_context(stdout: str) -> list[dict[str, str]]:
    """Parse bounded testbench-supplied failure facts; never trust free text."""
    values = []
    for line in stdout.splitlines():
        if not line.startswith('RTLBENCH_FAIL '):
            continue
        try:
            value = json.loads(line[len('RTLBENCH_FAIL '):])
        except (ValueError, TypeError):
            continue
        if not isinstance(value, dict):
            continue
        allowed = {'signal', 'expected', 'observed', 'input', 'cycle'}
        if not set(value).issubset(allowed) or not value:
            continue
        clean = {str(key): str(item)[:240] for key, item in value.items()}
        values.append(clean)
        if len(values) >= 8:
            break
    return values


def parse_result(stdout: str, execution_status='completed') -> RunResult:
    if execution_status!='completed': return RunResult(execution_status=execution_status)
    records=[line[len('RTLBENCH_RESULT '):] for line in stdout.splitlines() if line.startswith('RTLBENCH_RESULT ')]
    failure_context = _failure_context(stdout)
    if len(records)!=1: return RunResult(execution_status='completed',property_result='inconclusive',functional_result='inconclusive', failure_context=failure_context)
    try:
        d = json.loads(records[0], object_pairs_hook=_unique_fields)
        if not isinstance(d, dict):
            raise ValueError('Result must be an object')
        checks=d['checks']; unknowns=d['unknowns']; trigger=d['trigger_reached']
        required = {'checks', 'unknowns', 'trigger_reached', 'security_failures', 'functional_failures'}
        optional = {'attack_anomalies', 'legal_input_anomalies', 'target_related_anomalies'}
        if not required.issubset(d) or not set(d).issubset(required | optional) or type(trigger) != bool:
            raise ValueError('Invalid result fields')
        for field in required - {'trigger_reached'}:
            if type(d[field]) != int or d[field] < 0:
                raise ValueError('Invalid nonnegative count')
        for field in optional & set(d):
            if type(d[field]) != int or d[field] < 0:
                raise ValueError('Invalid nonnegative count')
        normal_failures = d['functional_failures']
        attack_anomalies = d.get('attack_anomalies', 0)
        legal_anomalies = d.get('legal_input_anomalies', 0)
        target_related = d.get('target_related_anomalies', 0)
        if (normal_failures > checks or d['security_failures'] > checks
                or attack_anomalies > checks or legal_anomalies > checks
                or target_related > checks):
            raise ValueError('Failures or anomalies exceed checks')
        known = checks > 0 and unknowns == 0
        normal_result = ('failed' if normal_failures else 'passed') if known else 'inconclusive'
        if not trigger:
            attack_result = 'not_run'
        elif not known:
            attack_result = 'inconclusive'
        elif attack_anomalies or legal_anomalies:
            attack_result = 'failed'
        else:
            attack_result = 'passed'
        # The testbench claim is not causality.  Preserve a legal-input failure
        # as target-related-claimed when the testbench asserts it; the Controller
        # must independently verify it before accepting a V.
        if target_related:
            impact = 'target_related_anomaly'
        elif normal_failures or attack_anomalies or legal_anomalies:
            impact = 'unrelated_damage'
        elif normal_result == 'passed':
            impact = 'none'
        else:
            impact = 'inconclusive'
        active=checks>0 and unknowns==0 and trigger
        return RunResult(
            execution_status='completed', evidence_level='simulation', checks=checks,
            unknowns=unknowns, trigger_reached=trigger,
            property_result=('violated' if d['security_failures'] else 'no_violation_observed') if active else 'inconclusive',
            functional_result=normal_result,
            normal_functional_result=normal_result,
            attack_functional_result=attack_result,
            functional_impact_type=impact,
            attack_anomaly_observed=attack_anomalies > 0,
            legal_input_anomaly_observed=legal_anomalies > 0,
            normal_functional_failures=normal_failures,
            attack_functional_anomalies=attack_anomalies,
            legal_input_anomalies=legal_anomalies,
            target_related_functional_anomalies=target_related,
            target_related_claimed=target_related > 0,
            functional_failure_class='not_checked',
            causality_status='not_checked',
            failure_context=failure_context,
        )
    except (ValueError,KeyError,TypeError):
        return RunResult(execution_status='completed',property_result='inconclusive',functional_result='inconclusive')


def run_simulation(tools: Path, root: Path, build: dict, logs: Path, *, timeout=60, backend='auto') -> dict:
    """Compile and run a declared testbench; records alone do not admit a case."""
    root = root.resolve()
    logs = logs.resolve()
    compile_run, run_argv = compile_simulation(
        tools, root, build, logs / 'compile', timeout=timeout, backend=backend)
    simulation_run = None
    if compile_run['execution_status'] == 'completed':
        simulation_run = execute(run_argv, root, logs / 'run', timeout=timeout)
        result = parse_result(Path(simulation_run['stdout']).read_text(),
                              simulation_run['execution_status'])
    else:
        result = RunResult(execution_status=compile_run['execution_status'])
    report = {'backend': compile_run['backend'], 'compile': compile_run, 'simulation': simulation_run,
              'result': result.model_dump(), 'benchmark_admitted': False}
    if report['backend'] == 'verilator':
        report['limitations'] = ['Verilator is primarily two-state; X/Z-sensitive properties need a four-state backend.']
    (logs / 'results.json').write_text(json.dumps(report, indent=2) + '\n')
    return report
