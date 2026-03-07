import re
from typing import Optional

from .config import SQL_DETECTION_PATTERNS, SQL_EXEC_PATTERNS, FIX_SUGGESTIONS


def contains_sql(code: str) -> bool:
    return any(re.search(p, code) for p in SQL_DETECTION_PATTERNS)


def is_safe(code: str) -> bool:
    has_prepared = bool(re.search(r'PreparedStatement\s+\w+\s*=', code))
    has_setter = bool(re.search(r'\.(setString|setInt|setLong)\s*\(', code))
    return has_prepared and has_setter


def find_vulnerable_line(code: str) -> Optional[str]:
    for pattern in SQL_EXEC_PATTERNS:
        for match in re.finditer(pattern, code):
            snippet = _extract_call(code, match.start())
            if snippet and _is_concatenated(snippet):
                return re.sub(r'\s+', ' ', snippet).strip()
    return None


def get_fix(vulnerable_line: str) -> Optional[str]:
    if not vulnerable_line:
        return None
    key = 'preparedstatement_concatenation' if '.prepareStatement(' in vulnerable_line else 'statement_concatenation'
    return FIX_SUGGESTIONS[key]


def _extract_call(code: str, start: int) -> Optional[str]:
    paren_start = code.find('(', start)
    if paren_start == -1:
        return None
    count, end = 0, paren_start
    for i in range(paren_start, len(code)):
        if code[i] == '(':
            count += 1
        elif code[i] == ')':
            count -= 1
            if count == 0:
                end = i + 1
                break
    return code[start:end] if end > paren_start else None


def _is_concatenated(snippet: str) -> bool:
    if any(s in snippet for s in ('.setString(', '.setInt(', '.setLong(')):
        return False
    content = snippet[snippet.find('('):]
    return bool(re.search(r'["\'][^"\']*\+', content) or re.search(r'\+[^"\']*["\']', content))
