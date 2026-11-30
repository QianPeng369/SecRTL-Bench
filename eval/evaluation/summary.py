"""Retain all planned jobs; exclude failed jobs from metric denominators."""
from collections import Counter, defaultdict
from ..core.common import read_json, write_json
from ..core.artifacts import job_directory, write_index
from pathlib import Path
from .composite import FORMULA, METHOD, METRICS as COMPOSITE_METRICS, composite_score
from ..core.lifecycle import locked_directory


LOCALIZATION_METRICS = {
    'mean_precision': 'precision', 'mean_recall': 'recall', 'mean_f1': 'f1',
    'hit_rate': 'hit', 'file_hit_rate': 'file_hit',
}


def _is_metric(name):
    return name.endswith(('_rate', '_accuracy')) or name.startswith('mean_')


def _current_scores(scores, stages=None):
    """Omit retired localization fields when presenting older saved records."""
    scores = dict(scores or {})
    if (stages or {}).get('localization') == 'not_reached':
        scores.pop('localization', None)
        scores['errors'] = {**scores.get('errors', {}), 'localization': 'not_reached'}
    if isinstance(scores.get('localization'), dict):
        scores['localization'] = {key: value for key, value in scores['localization'].items()
                                  if key not in {'iou', 'exact_match'}}
    return scores


def aggregate(records):
    n = len(records)
    metric_records = [r for r in records if r['status'] != 'failed']
    denominator = len(metric_records)
    def rate(fn):
        return sum(float(fn(r)) for r in metric_records) / denominator if denominator else None
    def section(r, key):
        if key == 'localization' and (r.get('stages') or {}).get(key) == 'not_reached':
            return {}
        return (r.get('scores') or {}).get(key) or {}
    tasks = {r['task'] for r in records}
    result = {'planned': n, 'statuses': dict(Counter(r['status'] for r in records)),
              'metric_denominator': denominator, 'excluded_failed': n - denominator,
              'evaluation_completed': sum(r.get('evaluated', False) or r['status'] == 'evaluated' for r in records)}
    if tasks & {'detection', 'end_to_end'}:
        result['detection_rate'] = rate(lambda r: section(r, 'detection').get('detected', False))
        result['detection_output_valid_rate'] = rate(lambda r: bool(section(r, 'detection')))
        for k in (1, 3, 5):
            result[f'cwe_top{k}_accuracy'] = rate(
                lambda r: section(r, 'detection').get(f'cwe_top{k}_match', False))
    if tasks & {'localization', 'end_to_end'}:
        result['valid_localization_rate'] = rate(
            lambda r: section(r, 'localization').get('valid', False))
        for metric, field in LOCALIZATION_METRICS.items():
            # Older saved scores do not contain enough information to recover
            # these metrics. Require re-evaluation rather than count unknowns
            # as misses. Failed jobs are excluded; other invalid/not-reached
            # outputs earn zero.
            available = all(not section(r, 'localization')
                            or section(r, 'localization').get('valid') is False
                            or field in section(r, 'localization') for r in metric_records)
            result[metric] = rate(lambda r: section(r, 'localization').get(field, 0)) if available else None
    if tasks & {'repair', 'end_to_end'}:
        result['repair_success_rate'] = rate(
            lambda r: section(r, 'repair').get('verdict') == 'accepted')
        for label, key in [('compile_rate', 'compile_success'),
                           ('functional_pass_rate', 'functional_pass')]:
            result[label] = rate(lambda r: section(r, 'repair').get(key, False))
    if 'end_to_end' in tasks:
        result['end_to_end_success_rate'] = rate(
            lambda r: (r.get('scores') or {}).get('end_to_end_passed', False))
        composites = [composite_score(r.get('scores') or {}, r.get('stages'))
                      for r in metric_records]
        for metric, field in COMPOSITE_METRICS.items():
            result[metric] = (sum(c[field] for c in composites) / denominator
                              if denominator and all(c is not None for c in composites) else None)
        result['composite_method'] = METHOD
    usage = Counter()
    for r in records:
        usage.update((r.get('cost') or {}).get('usage') or {})
    result['metrics_complete'] = all(r.get('evaluated') or r['status'] in {'failed', 'evaluated'} for r in records)
    if 'end_to_end' in tasks:
        result['composite_metrics_complete'] = (result['metrics_complete']
                                                and result['mean_score_100'] is not None)
    if tasks & {'localization', 'end_to_end'}:
        result['localization_metrics_complete'] = result['metrics_complete'] and all(
            result[metric] is not None for metric in LOCALIZATION_METRICS)
    if not result['metrics_complete']:
        for metric in list(result):
            if _is_metric(metric):
                result[metric] = None
    result['token_usage'] = dict(usage)
    result['llm_seconds'] = sum((r.get('cost') or {}).get('llm_seconds', 0) for r in records)
    result['usage_complete'] = bool(records) and all(
        (r.get('cost') or {}).get('usage_complete', False) for r in records)
    return result


def _group_metrics(group):
    entry = aggregate(group)
    ips, variants = defaultdict(list), defaultdict(list)
    for r in group:
        ips[r['baseline_id']].append(r)
        variants[r.get('variant_group', r['sample'])].append(r)
    entry['unique_ips'] = len(ips)
    entry['unique_v_configurations'] = len(variants)
    for name, grouped in [('ip_macro', ips), ('unique_v_macro', variants)]:
        grouped_scores = [aggregate(values) for values in grouped.values()]
        grouped_scores = [scores for scores in grouped_scores if scores['metric_denominator']]
        entry[name + '_groups'] = len(grouped_scores)
        entry[name] = {
            metric: (sum(x[metric] for x in grouped_scores) / len(grouped_scores)
                     if grouped_scores and all(x[metric] is not None for x in grouped_scores) else None)
            for metric in entry if _is_metric(metric)}
    return entry


@locked_directory
def summarize(directory, *, persist=True):
    directory = Path(directory)
    manifest = read_json(directory / 'run.json')
    groups = defaultdict(list)
    records = []
    for job in manifest['jobs']:
        path = job_directory(directory, job) / 'result.json'
        record = read_json(path) if path.exists() else {
            **job, 'status': 'pending', 'scores': {}, 'evaluated': False}
        if record['task'] == 'end_to_end':
            record['scores'] = {**(record.get('scores') or {}), 'composite': (
                composite_score(record.get('scores') or {}, record.get('stages'))
                if record['status'] != 'failed' and (record.get('evaluated') or record['status'] == 'evaluated')
                else None)}
        records.append(record)
        groups[job['task'] + '/' + job['level']].append(record)
    output = {'run_status': manifest['status'], 'groups': {}}
    def knowledge_mode(record):
        return record.get('knowledge_mode', 'full')
    for key, group in groups.items():
        entry = _group_metrics(group)
        if any(r['task'] == 'end_to_end' for r in group):
            entry['composite_formula'] = FORMULA
            if not entry['metrics_complete']:
                completed = [r for r in group if r['status'] != 'failed'
                             and (r.get('evaluated') or r['status'] == 'evaluated')]
                entry['completed_only'] = _group_metrics(completed)
        entry['per_instance'] = [{'job_id': r['job_id'], 'sample': r['sample'],
                                  'baseline_id': r['baseline_id'],
                                  'output_dir': str(job_directory(directory, r).relative_to(directory)),
                                  'status': r['status'], 'scores': _current_scores(r.get('scores'), r.get('stages')),
                                  'error': r.get('error'),
                                  **({'knowledge_mode': knowledge_mode(r)}
                                     if r.get('level') in {'D1', 'E1'} else {})} for r in group]
        if any(r.get('level') in {'D1', 'E1'} for r in group):
            entry['knowledge_modes'] = dict(Counter(
                knowledge_mode(r) for r in group))
            entry['mixed_knowledge_inputs'] = len(entry['knowledge_modes']) > 1
        output['groups'][key] = entry
    if persist:
        write_json(directory / 'summary.json', output)
        write_index(directory, manifest['jobs'], records)
    return output
