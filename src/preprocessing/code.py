"""
Java/SQL code preprocessing for RNN input.

Converts raw Java snippets into a normalized token sequence
by replacing meaningful patterns with symbolic tokens and
stripping noise that does not contribute to SQL injection detection.
"""

import re


# Noise patterns to remove before tokenization
_NOISE_PATTERNS = [
    r'IO\.logger\.log\([^;]+\);',
    r'IO\.writeLine\([^;]+\);',
    r'Level\.\w+',
    r'"Error[^"]*"',
    r'catch\s*\(\s*\w+\s+\w+\s*\)',
    r'finally\s*\{',
    r'\.close\s*\(\s*\);',
    r'if\s*\(\s*\w+\s*!=\s*null\s*\)',
]

# Matches any SQL string literal containing a SQL keyword
_SQL_STRING_RE = re.compile(
    r'"[^"]*\b(SELECT|INSERT|UPDATE|DELETE)\b[^"]*"',
    re.IGNORECASE,
)


def _sql_token(match: re.Match) -> str:
    """Return SQL_<KEYWORD>_PARAM if the string contains '?', else SQL_<KEYWORD>."""
    keyword = match.group(1).upper()
    suffix = '_PARAM' if '?' in match.group(0) else ''
    return f' SQL_{keyword}{suffix} '


def preprocess(snippet: str) -> str:
    """Normalize a Java code snippet into a symbolic token sequence.

    Steps:
        1. Remove noise (logging, null checks, close calls).
        2. Replace SQL string literals with typed tokens.
           Strings containing '?' produce SQL_<KW>_PARAM (parameterized query),
           others produce SQL_<KW> (hardcoded or concatenated outside the string).
        3. Replace concatenation operators.
        4. Normalize remaining string/numeric literals.
        5. Normalize punctuation and collapse whitespace.

    Args:
        snippet: Raw Java code snippet (single method body).

    Returns:
        A whitespace-separated string of normalized tokens.
    """
    for pattern in _NOISE_PATTERNS:
        snippet = re.sub(pattern, ' ', snippet, flags=re.IGNORECASE)

    # Replace SQL string literals — preserves the '?' signal before it disappears
    snippet = _SQL_STRING_RE.sub(_sql_token, snippet)

    # Replace concatenation operators
    snippet = re.sub(r'\+', ' CONCAT ', snippet)

    # Normalize remaining literals
    snippet = re.sub(r'"[^"]*"', ' STR ', snippet)
    snippet = re.sub(r"'[^']*'", ' STR ', snippet)
    snippet = re.sub(r'\b\d+\b', ' NUM ', snippet)

    # Normalize punctuation
    snippet = re.sub(r'[;{}\[\]]', ' ', snippet)
    snippet = re.sub(r'[(),]', ' ', snippet)
    snippet = re.sub(r'\.', ' DOT ', snippet)

    return ' '.join(snippet.split())
