"""Normalize Java code to a light lexical form."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Set

from src.preprocessing.code_helpers import contains_sql, strip_comments


@dataclass(frozen=True)
class Lexeme:
    """Store one lexical unit."""

    kind: str
    text: str


_RELEVANT_SQL = re.compile(
    r'\b(select|insert|update|delete|from|where|join|into|values|order|group|having|union|limit)\b',
    re.IGNORECASE,
)

_RELEVANT_JDBC = re.compile(
    r'\b(prepareStatement|createStatement|executeQuery|executeUpdate|execute|executeBatch|'
    r'executeLargeUpdate|addBatch|setString|setInt|setLong|setDouble|setFloat|setBoolean|'
    r'setObject|StringBuilder|String\.format)\b',
    re.IGNORECASE,
)

_TOKEN_RE = re.compile(
    r'"(?:\\.|[^"\\])*"'
    r"|'(?:\\.|[^'\\])*'"
    r'|\d+(?:\.\d+)?(?:[eE][+-]?\d+)?[fFdDlL]?'
    r'|[A-Za-z_]\w*'
    r'|==|!=|<=|>=|\+\+|--|\+=|-=|\*=|/=|&&|\|\||::'
    r'|[{}()\[\].,;:+\-*/%!?<>=]',
    re.DOTALL,
)

_DECL_RE = re.compile(
    r'(?:(?<=^)|(?<=[;{}(]))\s*'
    r'(?:(?:final|volatile|transient|static)\s+)*'
    r'(?:[A-Za-z_]\w*(?:\s*<[^;=(){}]+>)?(?:\s*\[\s*\])*)\s+'
    r'([A-Za-z_]\w*)\s*(?=[=;,:)])',
    re.MULTILINE,
)

_JAVA_KEYWORDS = {
    'abstract', 'assert', 'break', 'case', 'catch', 'class', 'continue', 'default', 'do',
    'else', 'enum', 'extends', 'final', 'finally', 'for', 'if', 'implements', 'import',
    'instanceof', 'interface', 'native', 'new', 'package', 'private', 'protected', 'public',
    'return', 'static', 'strictfp', 'super', 'switch', 'synchronized', 'this', 'throw',
    'throws', 'transient', 'try', 'volatile', 'while',
}

_JAVA_LITERALS = {'true', 'false', 'null'}

_KNOWN_TYPES = {
    'String',
    'StringBuilder',
    'Statement',
    'PreparedStatement',
    'Connection',
    'ResultSet',
    'SQLException',
    'List',
    'ArrayList',
    'Map',
    'HashMap',
    'Set',
    'HashSet',
    'int',
    'long',
    'double',
    'float',
    'boolean',
    'byte',
    'short',
    'char',
    'void',
}

_KNOWN_METHODS = {
    'prepareStatement',
    'createStatement',
    'executeQuery',
    'executeUpdate',
    'execute',
    'executeBatch',
    'executeLargeUpdate',
    'addBatch',
    'append',
    'toString',
    'trim',
    'strip',
    'stripLeading',
    'stripTrailing',
    'toLowerCase',
    'toUpperCase',
    'format',
    'getConnection',
    'next',
}

_SETTER_METHOD = re.compile(r'set[A-Z]\w*$')
_GETTER_METHOD = re.compile(r'get[A-Z]\w*$')
_RELEVANT_TOKENS = {
    'SQL_LIT',
    'prepareStatement',
    'createStatement',
    'executeQuery',
    'executeUpdate',
    'execute',
    'executeBatch',
    'executeLargeUpdate',
    'addBatch',
    'SET_PARAM',
    'StringBuilder',
    'append',
    'format',
    'toString',
}
_SINK_TOKENS = {
    'executeQuery',
    'executeUpdate',
    'execute',
    'executeBatch',
    'executeLargeUpdate',
}
_NON_SQL_COLLECTION_TOKENS = {'List', 'ArrayList', 'Map', 'HashMap', 'Set', 'HashSet'}
_NON_SQL_LOOP_TOKENS = {'for', 'while', 'do'}
_NON_SQL_BRANCH_TOKENS = {'if', 'switch'}
_NON_SQL_BUILDER_TOKENS = {'StringBuilder', 'append', 'toString'}
_NON_SQL_CONCAT_TOKENS = {'+', '+=', 'append'}
_SQL_COLLECTION_TOKENS = {'List', 'ArrayList', 'Map', 'HashMap', 'Set', 'HashSet'}
_SQL_STORAGE_TOKENS = {'put', 'add'}


def _is_string(lexeme: Lexeme) -> bool:
    return lexeme.kind == 'STRING'


def _is_char(lexeme: Lexeme) -> bool:
    return lexeme.kind == 'CHAR'


def _is_number(lexeme: Lexeme) -> bool:
    return lexeme.kind == 'NUMBER'


def _is_identifier(lexeme: Lexeme) -> bool:
    return lexeme.kind == 'ID'


def _scan_lexemes(code: str) -> List[Lexeme]:
    """Split code into lexical units."""
    lexemes: List[Lexeme] = []
    for match in _TOKEN_RE.finditer(code):
        text = match.group(0)
        if text.startswith('"'):
            kind = 'STRING'
        elif text.startswith("'"):
            kind = 'CHAR'
        elif text[0].isdigit():
            kind = 'NUMBER'
        elif text[0].isalpha() or text[0] == '_':
            kind = 'ID'
        elif text in {'==', '!=', '<=', '>=', '++', '--', '+=', '-=', '*=', '/=', '&&', '||', '::'}:
            kind = 'OP'
        else:
            kind = 'PUNC'
        lexemes.append(Lexeme(kind=kind, text=text))
    return lexemes


def _collect_declared_names(code: str) -> Set[str]:
    """Collect local variable names."""
    return {match.group(1) for match in _DECL_RE.finditer(code)}


def _strip_outer_braces(code: str) -> str:
    """Remove one outer brace pair."""
    code = code.strip()
    if code.startswith('{') and code.endswith('}'):
        return code[1:-1].strip()
    return code


def _placeholder(name: str, mapping: Dict[str, str], prefix: str, limit: int = 8) -> str:
    """Map one identifier to a bounded placeholder."""
    if name not in mapping:
        index = len(mapping) + 1
        mapping[name] = f'{prefix}_{index}' if index <= limit else f'{prefix}_X'
    return mapping[name]


def _raw_text(lexemes: List[Lexeme], index: int) -> str:
    if 0 <= index < len(lexemes):
        return lexemes[index].text
    return ''


def _normalize_identifier(
    index: int,
    lexemes: List[Lexeme],
    declared: Set[str],
    local_map: Dict[str, str],
    external_map: Dict[str, str],
) -> str:
    """Normalize one identifier."""
    text = lexemes[index].text
    prev_text = _raw_text(lexemes, index - 1)
    next_text = _raw_text(lexemes, index + 1)

    if text in _JAVA_KEYWORDS or text in _JAVA_LITERALS:
        return text

    if text in _KNOWN_TYPES:
        return text

    if prev_text == 'new':
        return 'TYPE_REF'

    if text[:1].isupper():
        return 'TYPE_REF'

    if next_text == '(':
        if _SETTER_METHOD.fullmatch(text):
            return 'SET_PARAM'
        if _GETTER_METHOD.fullmatch(text):
            return 'GET_VALUE'
        if text in _KNOWN_METHODS:
            return text
        return 'CALL'

    if prev_text == '.':
        return 'FIELD'

    if text in declared:
        return _placeholder(text, local_map, 'VAR')

    return _placeholder(text, external_map, 'EXT')


def _trim_to_sql_window(tokens: List[str]) -> List[str]:
    """Keep the main SQL and JDBC window."""
    relevant_indices = [index for index, token in enumerate(tokens) if token in _RELEVANT_TOKENS]
    if not relevant_indices:
        return tokens

    start = relevant_indices[0]
    while start > 0 and tokens[start - 1] != ';':
        start -= 1
    while start < len(tokens) and tokens[start] in {'{', '}'}:
        start += 1

    sink_indices = [index for index, token in enumerate(tokens) if token in _SINK_TOKENS]
    end = sink_indices[-1] if sink_indices else relevant_indices[-1]
    while end + 1 < len(tokens) and tokens[end] != ';':
        end += 1

    return tokens[start : end + 1]


def _normalize_non_sql_tokens(tokens: List[str]) -> List[str]:
    """Build one small shape profile for methods without SQL."""
    if not tokens:
        return ['NO_SQL']

    token_set = set(tokens)
    features = ['NO_SQL']

    if any(token in token_set for token in _NON_SQL_LOOP_TOKENS):
        features.append('NON_SQL_LOOP')
    if any(token in token_set for token in _NON_SQL_BRANCH_TOKENS):
        features.append('NON_SQL_BRANCH')
    if 'return' in token_set:
        features.append('NON_SQL_RETURN')
    if 'CALL' in token_set:
        features.append('NON_SQL_CALL')
    if any(token in token_set for token in _NON_SQL_COLLECTION_TOKENS):
        features.append('NON_SQL_COLLECTION')
    if any(token in token_set for token in _NON_SQL_BUILDER_TOKENS):
        features.append('NON_SQL_BUILDER')
    if any(token in token_set for token in _NON_SQL_CONCAT_TOKENS):
        features.append('NON_SQL_CONCAT')
    if '=' in token_set:
        features.append('NON_SQL_ASSIGN')

    return features


def _is_placeholder_token(token: str) -> bool:
    """Check if one token is a normalized variable placeholder."""
    return token.startswith('VAR_') or token.startswith('EXT_')


def _first_call_argument(tokens: List[str], call_token: str) -> List[str | None]:
    """Collect the first argument token for one call name."""
    arguments: List[str | None] = []
    for index, token in enumerate(tokens):
        if token != call_token:
            continue
        cursor = index + 1
        while cursor < len(tokens) and tokens[cursor] != '(':
            cursor += 1
        if cursor + 1 >= len(tokens):
            continue
        first_arg = tokens[cursor + 1]
        arguments.append(None if first_arg == ')' else first_arg)
    return arguments


def _has_dynamic_sql_shape(tokens: List[str]) -> bool:
    """Check if tokens contain a dynamic SQL build."""
    has_builder = 'StringBuilder' in tokens or 'append' in tokens
    has_format = 'format' in tokens
    has_concat_sql = (
        'SQL_LIT' in tokens and '+' in tokens and any(_is_placeholder_token(token) for token in tokens)
    )
    return has_builder or has_format or has_concat_sql


def _summarize_sql_tokens(full_tokens: List[str]) -> List[str]:
    """Add short summary tokens for SQL patterns."""
    features: List[str] = []
    sink_calls = list(_SINK_TOKENS)
    exec_args: List[str | None] = []
    for sink in sink_calls:
        exec_args.extend(_first_call_argument(full_tokens, sink))

    prepare_args = _first_call_argument(full_tokens, 'prepareStatement')
    has_sink = bool(exec_args)
    has_dynamic_sql = _has_dynamic_sql_shape(full_tokens)
    has_builder_sql = 'StringBuilder' in full_tokens or 'append' in full_tokens
    has_return = 'return' in full_tokens
    has_collection = any(token in _SQL_COLLECTION_TOKENS for token in full_tokens)
    has_storage = any(token in _SQL_STORAGE_TOKENS for token in full_tokens)

    features.append('HAS_SQL_SINK' if has_sink else 'NO_SQL_SINK')
    if has_dynamic_sql:
        features.append('HAS_DYNAMIC_SQL')
    if has_builder_sql:
        features.append('HAS_BUILDER_SQL')
    if 'format' in full_tokens:
        features.append('HAS_FORMAT_SQL')
    if any(arg == 'SQL_LIT' for arg in exec_args):
        features.append('EXEC_LITERAL_ARG')
    if any(arg is not None and _is_placeholder_token(arg) for arg in exec_args):
        features.append('EXEC_DYNAMIC_ARG')
    if any(arg == 'SQL_LIT' for arg in prepare_args):
        features.append('PREPARE_LITERAL_ARG')
    if any(arg is not None and _is_placeholder_token(arg) for arg in prepare_args):
        features.append('PREPARE_DYNAMIC_ARG')
    if has_dynamic_sql and not has_sink:
        features.append('DYNAMIC_SQL_NO_EXEC')
    if has_dynamic_sql and any(arg == 'SQL_LIT' for arg in exec_args):
        features.append('DYNAMIC_SQL_IGNORED')
    if has_builder_sql and any(arg == 'SQL_LIT' for arg in exec_args):
        features.append('BUILDER_SQL_IGNORED')
    if not has_sink and has_return:
        features.append('SQL_RESULT_ONLY')
    if not has_sink and has_collection:
        features.append('SQL_METADATA_ONLY')
    if not has_sink and has_storage:
        features.append('SQL_STORED_ONLY')

    return features


def has_sql_signal(snippet: str) -> bool:
    """Check if code has SQL or JDBC signal."""
    code = _strip_outer_braces(strip_comments(snippet))
    return bool(_RELEVANT_SQL.search(code) or _RELEVANT_JDBC.search(code))


def normalize_sql_code(snippet: str) -> List[str]:
    """Convert one method body to normalized lexical tokens."""
    code = _strip_outer_braces(strip_comments(snippet))
    has_signal = has_sql_signal(code)

    lexemes = _scan_lexemes(code)
    declared = _collect_declared_names(code)
    local_map: Dict[str, str] = {}
    external_map: Dict[str, str] = {}

    tokens: List[str] = []
    for index, lexeme in enumerate(lexemes):
        if _is_string(lexeme):
            literal = lexeme.text[1:-1]
            tokens.append('SQL_LIT' if contains_sql(literal) else 'STR_LIT')
            continue

        if _is_char(lexeme):
            tokens.append('CHAR_LIT')
            continue

        if _is_number(lexeme):
            tokens.append('NUM_LIT')
            continue

        if _is_identifier(lexeme):
            tokens.append(
                _normalize_identifier(index, lexemes, declared, local_map, external_map)
            )
            continue

        tokens.append(lexeme.text)

    if not has_signal:
        return _normalize_non_sql_tokens(tokens)

    trimmed_tokens = _trim_to_sql_window(tokens)
    trimmed_tokens.extend(_summarize_sql_tokens(tokens))
    return trimmed_tokens
