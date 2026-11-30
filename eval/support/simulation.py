import json
from pathlib import Path

from eval.support.schemas import RunResult
from eval.support.files import contained
from eval.support.eda import execute
from eval.support.eda import compile_simulation


def _unique_fields(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError('Duplicate result field')
        value[key] = item
    return value


def parse_result(stdout: str, execution_status='completed') -> RunResult:
    if execution_status!='completed': return RunResult(execution_status=execution_status)
    records=[line[len('RTLBENCH_RESULT '):] for line in stdout.splitlines() if line.startswith('RTLBENCH_RESULT ')]
    if len(records)!=1: return RunResult(execution_status='completed',property_result='inconclusive',functional_result='inconclusive')
    try:
        d = json.loads(records[0], object_pairs_hook=_unique_fields)
        if not isinstance(d, dict):
            raise ValueError('Result must be an object')
        checks=d['checks']; unknowns=d['unknowns']; trigger=d['trigger_reached']
        required = {'checks', 'unknowns', 'trigger_reached', 'security_failures', 'functional_failures'}
        # Frozen impact-aware reporters append these counters to the original
        # five-field protocol. Accept only these known extensions, retaining
        # strict validation for malformed or unrecognized result records.
        optional_counts = {'attack_anomalies', 'legal_input_anomalies',
                           'target_related_anomalies'}
        if not required <= set(d) or set(d) - required - optional_counts or type(trigger) != bool:
            raise ValueError('Invalid result fields')
        for field in set(d) - {'trigger_reached'}:
            if type(d[field]) != int or d[field] < 0:
                raise ValueError('Invalid nonnegative count')
        bounded_counts = {'security_failures', 'functional_failures'} | (set(d) & optional_counts)
        if any(d[field] > checks for field in bounded_counts):
            raise ValueError('Failures exceed checks')
        active=checks>0 and unknowns==0 and trigger
        return RunResult(execution_status='completed',evidence_level='simulation',checks=checks,unknowns=unknowns,trigger_reached=trigger,
                         property_result=('violated' if d['security_failures'] else 'no_violation_observed') if active else 'inconclusive',
                         functional_result=('failed' if d['functional_failures'] else 'passed') if checks>0 and unknowns==0 else 'inconclusive')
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
