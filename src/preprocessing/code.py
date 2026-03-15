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
_SQL_STRING_RE = re.compile(r'"[^"]*\b(SELECT|INSERT|UPDATE|DELETE)\b[^"]*"', re.IGNORECASE)
_SETTER_RE = re.compile(r'\.\s*set(String|Int|Long|Double|Float|Boolean|Object)\s*\(', re.IGNORECASE)
_EXECUTE_CALLS = {
    r'\.\s*executeQuery\s*\(': ' EXECUTE_QUERY ',
    r'\.\s*executeUpdate\s*\(': ' EXECUTE_UPDATE ',
    r'\.\s*executeBatch\s*\(': ' EXECUTE_BATCH ',
    r'\.\s*execute\s*\(': ' EXECUTE_GENERIC ',
    r'\.\s*addBatch\s*\(': ' ADD_BATCH ',
}
_DYNAMIC_SQL_ASSIGN_RE = re.compile(
    r'\b(?:String|StringBuilder)\s+(\w*(?:sql|query)\w*)\s*=\s*[^;]*\+[^;]*;',
    re.IGNORECASE,
)
_EXECUTE_DYNAMIC_VAR_RE = re.compile(
    r'(?:EXECUTE_QUERY|EXECUTE_UPDATE|EXECUTE_GENERIC|ADD_BATCH)\s*(\w*(?:sql|query)\w*)',
    re.IGNORECASE,
)


def _sql_token(match: re.Match) -> str:
    """Emit richer SQL tokens so the model sees query shape and safety signals."""
    sql = match.group(0)
    keyword = match.group(1).upper()
    tokens = [f'SQL_{keyword}']
    if '?' in sql:
        tokens.append('SQL_PARAM_QUERY')
    if ' WHERE ' in sql.upper():
        tokens.append('SQL_WHERE')
    if ' LIKE ' in sql.upper():
        tokens.append('SQL_LIKE')
    if ' ORDER BY ' in sql.upper():
        tokens.append('SQL_ORDER_BY')
    if ' SET ' in sql.upper():
        tokens.append('SQL_SET')
    param_count = sql.count('?')
    if param_count == 1:
        tokens.append('SQL_PARAM_COUNT_1')
    elif param_count >= 2:
        tokens.append('SQL_PARAM_COUNT_2PLUS')
    return ' ' + ' '.join(tokens) + ' '


def _annotate_sql_concat(snippet: str) -> str:
    """Mark concatenation patterns that likely inject variables into SQL strings."""
    sql_concat_patterns = [
        r'"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"\s*\+\s*[A-Za-z_]\w*',
        r'[A-Za-z_]\w*\s*\+\s*"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"',
        r'"[^"]*"\s*\+\s*[A-Za-z_]\w*\s*\+\s*"[^"]*"',
        r'String\.format\s*\(\s*"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"',
        r'new\s+StringBuilder\s*\(\s*"[^"]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^"]*"',
    ]
    for pattern in sql_concat_patterns:
        snippet = re.sub(pattern, lambda m: f' SQL_VAR_CONCAT {m.group(0)} ', snippet, flags=re.IGNORECASE)
    return snippet


def _annotate_dynamic_sql(snippet: str) -> str:
    """Mark SQL/query variables that are built dynamically then executed later."""
    snippet = _DYNAMIC_SQL_ASSIGN_RE.sub(lambda m: f' SQL_DYNAMIC_ASSIGN {m.group(0)} ', snippet)
    return snippet


def _annotate_sink_presence(snippet: str) -> str:
    """Add explicit high-level sink markers so vulnerable presence can dominate."""
    has_vuln = False
    has_safe = False

    if re.search(r'SQL_VAR_CONCAT', snippet):
        has_vuln = True
    if re.search(r'SQL_DYNAMIC_ASSIGN', snippet):
        has_vuln = True
    if re.search(r'\.\s*addBatch\s*\(\s*"[^"]*\+\s*[A-Za-z_]\w*', snippet, flags=re.IGNORECASE):
        has_vuln = True
    if re.search(r'HAS_CREATE_STATEMENT', snippet):
        has_vuln = True

    if re.search(r'HAS_PREPARED_STATEMENT', snippet):
        has_safe = True
    if re.search(r'SQL_PARAM_QUERY', snippet):
        has_safe = True
    if re.search(r'JDBC_SETTER_COUNT_', snippet):
        has_safe = True

    prefix = []
    if has_vuln:
        prefix.append('HAS_VULN_SINK')
    if has_safe:
        prefix.append('HAS_SAFE_SINK')
    if prefix:
        return f'{" ".join(prefix)} {snippet}'
    return snippet


def _inject_jdbc_tokens(snippet: str) -> str:
    """Add explicit JDBC behavior markers before generic normalization."""
    setter_count = len(_SETTER_RE.findall(snippet))
    snippet = re.sub(r'\.\s*prepareStatement\s*\(', ' HAS_PREPARED_STATEMENT prepareStatement(', snippet)
    snippet = re.sub(r'\.\s*createStatement\s*\(', ' HAS_CREATE_STATEMENT createStatement(', snippet)
    for pattern, token in _EXECUTE_CALLS.items():
        snippet = re.sub(pattern, token, snippet, flags=re.IGNORECASE)
    snippet = _SETTER_RE.sub(lambda m: f' JDBC_SETTER SET_{m.group(1).upper()}(', snippet)
    if setter_count == 1:
        snippet = f' JDBC_SETTER_COUNT_1 {snippet}'
    elif setter_count >= 2:
        snippet = f' JDBC_SETTER_COUNT_2PLUS {snippet}'
    return snippet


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

    snippet = _annotate_sql_concat(snippet)
    snippet = _annotate_dynamic_sql(snippet)
    snippet = _inject_jdbc_tokens(snippet)
    snippet = _annotate_sink_presence(snippet)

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
    snippet = _EXECUTE_DYNAMIC_VAR_RE.sub(lambda m: f' EXECUTE_DYNAMIC_SQL {m.group(1)} ', snippet)

    return ' '.join(snippet.split())
