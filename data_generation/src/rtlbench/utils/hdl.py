"""Small HDL source helpers shared by deterministic analyzers."""
from __future__ import annotations


def strip_verilog_comments(text: str) -> str:
    """Remove // and /* */ comments while preserving string literals."""
    out = []
    index, size = 0, len(text)
    in_string = False
    while index < size:
        char = text[index]
        if in_string:
            out.append(char)
            if char == '\\' and index + 1 < size:
                out.append(text[index + 1])
                index += 2
                continue
            if char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            out.append(char)
            index += 1
            continue
        if text.startswith('//', index):
            end = text.find('\n', index)
            if end < 0:
                break
            out.append('\n')
            index = end + 1
            continue
        if text.startswith('/*', index):
            end = text.find('*/', index + 2)
            segment = text[index:size] if end < 0 else text[index:end + 2]
            out.append('\n' * segment.count('\n'))
            index = size if end < 0 else end + 2
            continue
        out.append(char)
        index += 1
    return ''.join(out)
