"""
Generic Java source code parsing utilities.

Provides function extraction and body cleaning, shared across
dataset building and inference pipelines.
"""

import re
from typing import Any, Dict, List


# SQL patterns used to filter relevant functions
_SQL_KEYWORDS = re.compile(
    r'\b(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|EXEC|UNION|FROM|WHERE)\b',
    re.IGNORECASE,
)
_SQL_EXECUTE = re.compile(
    r'\.execute(Query|Update|Batch)?\s*\(',
    re.IGNORECASE,
)

# Matches Java method signatures (public/private/protected)
_METHOD_PATTERN = re.compile(
    r'(?:public|private|protected)(?:\s+static)?(?:\s+final)?\s+'
    r'[\w.<>?\[\]]+\s+(\w+)\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\s*\{',
    re.MULTILINE,
)

# Matches a ground-truth annotation on the line immediately before a method
_LABEL_PATTERN = re.compile(r'//\s*@(vulnerable|safe)\s*$', re.IGNORECASE)


def _line_index_for_offset(line_start_offsets: List[int], offset: int) -> int:
    """Return the zero based line index for one character offset."""
    return next(
        (index for index, line_offset in reversed(list(enumerate(line_start_offsets))) if line_offset <= offset),
        0,
    )


def extract_functions(source: str) -> List[Dict[str, Any]]:
    """Extract all methods from a Java source string.

    Returns a list of dicts with keys 'name', 'body', and optionally 'label'
    (True = vulnerable, False = safe) when a // @vulnerable or // @safe
    annotation is present on the line immediately preceding the method.
    """
    lines = source.splitlines(keepends=True)
    # Build a map: char offset of line start -> line index
    line_start_offsets = []
    pos = 0
    for line in lines:
        line_start_offsets.append(pos)
        pos += len(line)

    def label_before(match_start: int):
        """Return True/False/None depending on annotation before method."""
        # Find which line the method signature starts on
        idx = _line_index_for_offset(line_start_offsets, match_start)
        if idx is None or idx == 0:
            return None
        prev_line = lines[idx - 1]
        m = _LABEL_PATTERN.search(prev_line)
        if m:
            return m.group(1).lower() == 'vulnerable'
        return None

    functions = []
    for match in _METHOD_PATTERN.finditer(source):
        start = match.end() - 1
        depth, i = 0, start
        while i < len(source):
            if source[i] == '{':
                depth += 1
            elif source[i] == '}':
                depth -= 1
                if depth == 0:
                    entry = {
                        'name': match.group(1),
                        'body': source[start:i + 1],
                        'source': source[match.start():i + 1],
                        'start_line': _line_index_for_offset(line_start_offsets, match.start()) + 1,
                        'body_start_line': _line_index_for_offset(line_start_offsets, start) + 1,
                    }
                    lbl = label_before(match.start())
                    if lbl is not None:
                        entry['label'] = lbl
                    functions.append(entry)
                    break
            i += 1
    return functions


def clean(body: str) -> str:
    """Strip comments and outer braces from a method body, collapse whitespace."""
    body = re.sub(r'//[^\n]*', '', body)
    body = re.sub(r'/\*.*?\*/', '', body, flags=re.DOTALL)
    body = re.sub(r'^\s*\{', '', body)
    body = re.sub(r'\}\s*$', '', body)
    return ' '.join(body.split())


def has_sql(body: str) -> bool:
    """Return True if the method body contains SQL keywords and an execute call."""
    return bool(_SQL_KEYWORDS.search(body) and _SQL_EXECUTE.search(body))
