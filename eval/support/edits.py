"""Turn bounded source edits into a patch for the supplied V payload."""
from pathlib import Path
import difflib
import re
from pydantic import Field
from eval.support.schemas import StrictModel
from eval.support.files import contained
from eval.support.patch import apply_unified_diff


class Edit(StrictModel):
    file: str
    old: str = Field(min_length=1)
    new: str


def _locate_edit(text: str, old: str) -> str | None:
    """Find the unique source span for an edit, tolerating newline/indent drift.

    The replacement still uses the actual matched text, so the DUT semantics are
    changed exactly where the model pointed. Ambiguous matches are rejected.
    """
    if text.count(old) == 1:
        return old
    if text.count(old) > 1:
        return None
    alternatives = []
    if '\r\n' in text and '\r\n' not in old:
        alternatives.append(old.replace('\n', '\r\n'))
    if '\r\n' in old and '\r\n' not in text:
        alternatives.append(old.replace('\r\n', '\n'))
    for candidate in alternatives:
        if candidate != old and text.count(candidate) == 1:
            return candidate
    lines = old.splitlines()
    if not lines:
        return None
    pattern = r'\r?\n'.join(r'[ \t]*' + re.escape(line.lstrip()) for line in lines)
    matches = list(re.finditer(pattern, text, re.M))
    return matches[0].group(0) if len(matches) == 1 else None


def edits_to_patch(root: Path, build: dict, edits: list[Edit | dict]) -> str:
    edits = [Edit.model_validate(edit) for edit in edits]
    allowed = set(build['compile_files'])
    current = {name: contained(root, name).read_text() for name in allowed}
    changed = dict(current)
    for edit in edits:
        if edit.file not in allowed:
            raise ValueError('Edit must target an existing DUT compile file')
        actual = _locate_edit(changed[edit.file], edit.old)
        if actual is None or actual == edit.new:
            raise ValueError('Edit old text must match exactly once and change the DUT')
        if 'RTLBENCH_RESULT' in edit.new or re.search(r'\bmodule\b', edit.new):
            raise ValueError('Edits cannot add modules or benchmark result producers')
        changed[edit.file] = changed[edit.file].replace(actual, edit.new, 1)
    pieces = []
    for name in sorted(allowed):
        if changed[name] != current[name]:
            if not current[name].endswith('\n') or not changed[name].endswith('\n'):
                raise ValueError('Modified DUT files must retain final newlines')
            pieces.extend(difflib.unified_diff(current[name].splitlines(keepends=True),
                          changed[name].splitlines(keepends=True), fromfile='a/' + name, tofile='b/' + name))
    patch = ''.join(pieces)
    apply_unified_diff(current, patch, allowed)
    return patch
