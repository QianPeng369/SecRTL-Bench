"""Shared source-excerpt resolution and line metrics for all submission graders."""
from __future__ import annotations

from pydantic import Field, StrictStr, model_validator

from eval.support.files import contained
from eval.support.schemas import StrictModel, Span


class LocationAnswer(Span):
    description: str = ''


class LocalizationCandidate(StrictModel):
    file: StrictStr = Field(description='Exact sources[].file path in build.compile_files; '
                            'copy the excerpt and all context from this same file.')
    source_excerpt: StrictStr = Field(
        min_length=1, description='Exact contiguous complete lines copied from the supplied source; '
        'preserve blank lines, internal spaces and tabs, JSON-escaped exactly once; '
        'no line numbers, markdown fences, ellipses, or proposed changes.')
    context_before: StrictStr = Field(
        default='', description='Omit or leave empty when source_excerpt is unique in its file. '
        'Only for repeated code, copy contiguous lines immediately before source_excerpt '
        'from the same file, preserving intervening blank lines; not part of the predicted range.')
    context_after: StrictStr = Field(
        default='', description='Omit or leave empty when source_excerpt is unique in its file. '
        'Only for repeated code, copy contiguous lines immediately after source_excerpt '
        'from the same file, preserving intervening blank lines; not part of the predicted range.')
    start_line: int | None = Field(default=None, ge=1, description='Optional estimated line; diagnostic only.')
    end_line: int | None = Field(default=None, ge=1, description='Optional estimated line; diagnostic only.')
    description: str = ''

    @model_validator(mode='after')
    def nonblank_excerpt(self):
        if not self.source_excerpt.strip():
            raise ValueError('source_excerpt must contain source code')
        return self


def _matches(lines, excerpt, before, after, normalize=False):
    if normalize:
        lines, excerpt, before, after = [
            [line.strip(' \t') for line in block]
            for block in (lines, excerpt, before, after)
        ]
    matches = []
    for start in range(len(lines) - len(excerpt) + 1):
        end = start + len(excerpt)
        if lines[start:end] != excerpt:
            continue
        if before and (start < len(before) or lines[start-len(before):start] != before):
            continue
        if after and lines[end:end+len(after)] != after:
            continue
        matches.append((start + 1, end))
    return matches


def resolve_localization(output, sources, compile_files):
    """Keep raw predictions and resolve only unique contiguous source excerpts.

    Legacy line-only submissions remain readable for offline evaluation. Fresh API
    responses are separately validated by LocalizationOutput, which requires quotes.
    Cached resolutions are always recomputed from localization_raw when present.
    """
    raw = output.get('localization_raw', output.get('localization', []))
    legacy = bool(raw) and all('source_excerpt' not in item for item in raw)
    if legacy and 'localization_raw' in output:
        # A source-excerpt result must not silently become a line-only prediction.
        raise ValueError('localization_raw requires source_excerpt')
    if any('source_excerpt' not in item for item in raw) and not legacy:
        raise ValueError('Cannot mix source excerpts and legacy line-only locations')
    source_by_file = {item['file']: item['content'].splitlines() for item in sources}
    allowed = set(compile_files)
    locations, candidates, diagnostics = [], [], []
    for index, item in enumerate(raw):
        diagnostic = {'index': index, 'candidate_count': 0}
        if legacy:
            location = LocationAnswer.model_validate(item).model_dump()
            locations.append(location)
            diagnostic.update(status='legacy_line_numbers', candidate_count=1,
                              resolved_start_line=location['start_line'],
                              resolved_end_line=location['end_line'])
            diagnostics.append(diagnostic)
            continue
        candidate = LocalizationCandidate.model_validate(item).model_dump(exclude_none=True)
        candidates.append(candidate)
        file = candidate['file']
        if file not in allowed or file not in source_by_file:
            diagnostic['status'] = 'invalid_file'
            diagnostics.append(diagnostic)
            continue
        excerpt = candidate['source_excerpt'].splitlines()
        before = candidate['context_before'].splitlines()
        after = candidate['context_after'].splitlines()
        matches = _matches(source_by_file[file], excerpt, before, after)
        method = 'exact'
        if not matches:
            matches = _matches(source_by_file[file], excerpt, before, after, normalize=True)
            method = 'whitespace_normalized'
        diagnostic['candidate_count'] = len(matches)
        if len(matches) != 1:
            diagnostic['status'] = 'ambiguous' if matches else 'not_found'
        else:
            start, end = matches[0]
            locations.append({'file': file, 'start_line': start, 'end_line': end,
                              'description': candidate['description']})
            diagnostic.update(status=method, resolved_start_line=start, resolved_end_line=end)
        diagnostics.append(diagnostic)
    resolved = sum(item['status'] in {'exact', 'whitespace_normalized', 'legacy_line_numbers'}
                   for item in diagnostics)
    result = {**output, 'localization': locations,
              'localization_resolution': {
                  'method': 'legacy_line_numbers' if legacy else 'source_excerpt',
                  'total': len(raw), 'resolved': resolved,
                  'all_resolved': resolved == len(raw), 'items': diagnostics}}
    if not legacy:
        result['localization_raw'] = candidates
    return result


def localization_score(sample, output):
    """Grade unique source lines with hit, precision, recall and F1.

    ``hit`` records whether the selected code reaches a labeled line; precision
    and F1 also penalize unnecessarily wide selections.  All scores still use
    injection spans as labels, rather than adjudicated semantic root causes.
    """
    # Resolve again for saved/offline submissions, using their raw excerpts.
    # Cached coordinates and resolution diagnostics are not authoritative.
    if 'localization' not in output and 'localization_raw' not in output:
        raise KeyError('localization')
    output = resolve_localization(output, sample.sources, sample.build['compile_files'])
    spans = [LocationAnswer.model_validate(x) for x in output['localization']]
    expected = {(x['file'], line)
                for x in sample.truth['localization']['causal_spans']
                for line in range(x['start_line'], x['end_line'] + 1)}
    if not expected:
        raise ValueError('Localization ground truth must not be empty')
    for file, line in expected:
        if file not in sample.build['compile_files'] or not 1 <= line <= len(
                contained(sample.path, file).read_text().splitlines()):
            raise ValueError('Localization ground truth does not match V')
    predicted = set()
    valid = output['localization_resolution']['all_resolved']
    for item in spans:
        if item.file not in sample.build['compile_files'] or item.end_line > len(
                contained(sample.path, item.file).read_text().splitlines()):
            valid = False
            continue
        predicted.update((item.file, line) for line in range(item.start_line, item.end_line + 1))
    matched = len(predicted & expected) if valid else 0
    precision = matched / len(predicted) if predicted else 0.0
    recall = matched / len(expected)
    f1 = 2 * precision * recall / (precision + recall) if matched else 0.0
    return {'valid': valid,
            'precision': precision, 'recall': recall, 'f1': f1,
            'hit': valid and bool(matched),
            'file_hit': valid and bool({file for file, _ in predicted}
                                       & {file for file, _ in expected}),
            'matched_lines': matched, 'predicted_lines': len(predicted),
            'expected_lines': len(expected),
            'causal_status': sample.truth['localization'].get('causal_status'),
            'label_convention': 'injection_spans_as_correct_locations'}
