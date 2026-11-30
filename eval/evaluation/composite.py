"""V4 process/outcome score derived only from saved private evaluation evidence."""
from __future__ import annotations

import math

METHOD = 'e2e_process_outcome_v4'
FORMULA = 'P=0.60*C+0.30*L+0.10*min(C,L); S=23*P+15*F+24*V+11*F*V+27*P*F*V'
METRICS = {
    'mean_score_100': 'score_100',
    'mean_C_rr_at5': 'C_rr_at5',
    'mean_L_line_f1': 'L_line_f1',
    'mean_P_process_quality': 'P_process_quality',
    'verified_functional_pass_rate': 'F_functional',
    'verified_security_pass_rate': 'V_security',
    'full_repair_rate': 'full_repair',
    **{'mean_' + key: key for key in (
        'process_base_points', 'functional_points', 'security_points',
        'joint_pass_bonus_points', 'process_completion_bonus_points')},
}


def _unit(value):
    value = float(value)
    if not math.isfinite(value) or not 0 <= value <= 1:
        raise ValueError('Composite component must be in [0, 1]')
    return value


def outcomes(repair, stages):
    """Match V4 evidence guards; security credit does not require functional pass."""
    report = (repair.get('evidence') or {}).get('report') or {}
    result = report.get('result') or {}
    coverage = report.get('coverage') or {}
    usable = (repair.get('patch_applied') is True
              and repair.get('compile_success') is True
              and result.get('execution_status') == 'completed')
    measured = usable and coverage.get('passed') is True
    f = int(measured and repair.get('functional_pass') is True
            and result.get('functional_result') == 'passed')
    v = int(measured and repair.get('security_pass') is True
            and result.get('property_result') == 'no_violation_observed'
            and result.get('trigger_reached') is True
            and result.get('checks', 0) > 0 and result.get('unknowns') == 0)
    if stages.get('repair') in {'not_reached', 'failed'}:
        return 0, 0, stages['repair'], stages['repair']
    if not repair or not report:
        fs = vs = 'missing_evaluation'
    elif not usable:
        fs = vs = 'build_or_execution_not_valid'
    elif coverage.get('passed') is not True:
        fs = vs = 'inconclusive_coverage'
    else:
        fs = 'passed' if f else ('failed' if result.get('functional_result') == 'failed' else 'inconclusive')
        vs = 'passed' if v else ('violated' if result.get('property_result') == 'violated' else 'inconclusive')
    return f, v, fs, vs


def composite_score(scores, stages=None):
    """Return None for unrecoverable legacy/unsupported labels, rather than inventing scores."""
    stages = stages or {}
    detection = scores.get('detection') or {}
    expected = detection.get('expected_cwe_ids', [])
    if detection and (detection.get('expected_vulnerable') is not True or len(expected) != 1):
        return None
    predicted = detection.get('predicted_cwe_ids', [])
    rank = next((i + 1 for i, cwe in enumerate(predicted[:5]) if cwe in expected), 0)
    c = 1 / rank if rank else 0.0
    location = scores.get('localization') or {}
    if stages.get('localization') in {'not_reached', 'failed'} or location.get('valid') is False:
        l, provenance = 0.0, 'invalid_or_not_reached'
    elif 'f1' in location:
        l, provenance = _unit(location['f1']), 'saved_line_f1'
    elif 'iou' in location:
        iou = _unit(location['iou'])
        l, provenance = 2 * iou / (1 + iou), 'derived_from_saved_set_iou'
    elif location or stages.get('localization') == 'completed':
        return None
    else:
        l, provenance = 0.0, 'missing_stage'
    f, v, fs, vs = outcomes(scores.get('repair') or {}, stages)
    p = 0.6 * c + 0.3 * l + 0.1 * min(c, l)
    points = {'process_base_points': 23 * p, 'functional_points': 15 * f,
              'security_points': 24 * v, 'joint_pass_bonus_points': 11 * f * v,
              'process_completion_bonus_points': 27 * p * f * v}
    return {'method': METHOD, 'C_rr_at5': c, 'L_line_f1': l,
            'P_process_quality': p, 'F_functional': f, 'V_security': v,
            'full_repair': f * v, **points, 'score_100': sum(points.values()),
            'localization_provenance': provenance,
            'functional_evidence_status': fs, 'security_evidence_status': vs}
