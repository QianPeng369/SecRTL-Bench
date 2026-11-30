"""Measured operation coverage is distinct from reporter clock sample counts."""
import json
import re


def validate_coverage(stdout: str, requirements: dict[str, int]) -> dict:
    if any(not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*', name) or type(count) is not int or count < 1
           for name, count in requirements.items()):
        raise ValueError('Coverage needs safe names and positive minimum counts')
    counts, errors = {}, []
    for line in stdout.splitlines():
        if not line.startswith('RTLBENCH_COVERAGE '):
            continue
        try:
            item = json.loads(line[len('RTLBENCH_COVERAGE '):])
            name, count = item['name'], item['count']
            if set(item) != {'name', 'count'} or name in counts or type(count) is not int or count < 0:
                raise ValueError()
            counts[name] = count
        except (ValueError, TypeError, KeyError):
            errors.append('invalid_or_duplicate_coverage_record')
    missing = {name: {'required': minimum, 'observed': counts.get(name, 0)}
               for name, minimum in requirements.items() if counts.get(name, 0) < minimum}
    return {'counts': counts, 'requirements': requirements, 'missing': missing,
            'errors': errors, 'passed': not missing and not errors}
