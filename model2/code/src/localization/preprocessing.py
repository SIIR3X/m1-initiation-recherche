"""Build line level lexical inputs for model 2."""

from __future__ import annotations

from typing import Dict, List, Mapping, Sequence

from src.localization.labels import _strip_comments_keep_lines
from src.preprocessing.code_lexical import (
    Lexeme,
    _collect_declared_names,
    _is_char,
    _is_identifier,
    _is_number,
    _is_string,
    _normalize_identifier,
    _TOKEN_RE,
)
from src.preprocessing.code_helpers import contains_sql
from src.preprocessing.code_tokens import tokenize_sql_flow


CONTROL_TOKENS = ('PREV_LINE', 'TARGET_LINE', 'NEXT_LINE', 'EMPTY_LINE')
_EXEC_TOKENS = {'executeQuery', 'executeUpdate', 'execute', 'executeBatch', 'executeLargeUpdate'}


def _scan_lexemes_with_lines(code: str) -> tuple[List[Lexeme], List[int]]:
    """Split code into lexemes with one line number per lexeme."""
    lexemes: List[Lexeme] = []
    line_numbers: List[int] = []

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
        line_numbers.append(code.count('\n', 0, match.start()) + 1)

    return lexemes, line_numbers


def tokenize_function_source_lines(function_source: str) -> List[List[str]]:
    """Normalize one full function source line by line."""
    code = _strip_comments_keep_lines(function_source)
    lexemes, line_numbers = _scan_lexemes_with_lines(code)
    declared = _collect_declared_names(code)
    local_map: Dict[str, str] = {}
    external_map: Dict[str, str] = {}

    total_lines = max(len(code.splitlines()), 1)
    line_tokens: List[List[str]] = [[] for _ in range(total_lines)]

    for index, lexeme in enumerate(lexemes):
        if _is_string(lexeme):
            literal = lexeme.text[1:-1]
            token = 'SQL_LIT' if contains_sql(literal) else 'STR_LIT'
        elif _is_char(lexeme):
            token = 'CHAR_LIT'
        elif _is_number(lexeme):
            token = 'NUM_LIT'
        elif _is_identifier(lexeme):
            token = _normalize_identifier(index, lexemes, declared, local_map, external_map)
        else:
            token = lexeme.text

        line_tokens[line_numbers[index] - 1].append(token)

    return line_tokens


def should_keep_line(source_line: str, tokens: List[str]) -> bool:
    """Return True when one source line should become one sample."""
    stripped = source_line.strip()
    if not stripped:
        return False
    if stripped == '}' and not tokens:
        return False
    if stripped == '}' and tokens == ['}']:
        return False
    return True


def _has_variable_token(tokens: Sequence[str]) -> bool:
    """Return True when one token sequence has one placeholder variable."""
    return any(
        token.startswith('VAR_') or token.startswith('EXT_')
        for token in tokens
    )


def build_line_feature_tokens(
    tokens: List[str],
    analysis_tags: Sequence[str] | None = None,
) -> List[str]:
    """Build small structural hints for one line."""
    features: List[str] = []

    if 'SQL_LIT' in tokens:
        features.append('LINE_HAS_SQL')
    if 'prepareStatement' in tokens:
        features.append('LINE_HAS_PREPARE')
    if any(token in _EXEC_TOKENS for token in tokens):
        features.append('LINE_HAS_EXEC')
    if 'addBatch' in tokens:
        features.append('LINE_HAS_BATCH')
    if 'SET_PARAM' in tokens:
        features.append('LINE_HAS_BIND')
    if 'format' in tokens:
        features.append('LINE_HAS_FORMAT')
    if 'StringBuilder' in tokens or 'append' in tokens:
        features.append('LINE_HAS_BUILDER')
    if '+' in tokens and 'SQL_LIT' in tokens and _has_variable_token(tokens):
        features.append('LINE_HAS_DYNAMIC_SQL')

    if analysis_tags:
        features.extend(analysis_tags)

    return features


def build_function_context_tokens(function_body: str) -> List[str]:
    """Build short structural tokens for one whole function."""
    return [f'FUNC_{token}' for token in tokenize_sql_flow(function_body)]


def build_line_context_text(
    line_tokens: List[List[str]],
    target_line: int,
    radius: int = 2,
    function_tokens: List[str] | None = None,
    line_tags: Mapping[int, Sequence[str]] | None = None,
) -> str:
    """Build one context window centered on one line number."""
    tokens = ['METHOD_START']

    for offset in range(-radius, radius + 1):
        line_index = target_line - 1 + offset
        if offset < 0:
            tokens.append('PREV_LINE')
        elif offset == 0:
            tokens.append('TARGET_LINE')
        else:
            tokens.append('NEXT_LINE')

        if 0 <= line_index < len(line_tokens) and line_tokens[line_index]:
            current_tokens = line_tokens[line_index]
            current_tags = line_tags.get(line_index + 1, ()) if line_tags else ()
            tokens.extend(current_tokens)
            tokens.extend(build_line_feature_tokens(current_tokens, current_tags))
        else:
            tokens.append('EMPTY_LINE')

    if function_tokens:
        tokens.append('FUNCTION_CONTEXT')
        tokens.extend(function_tokens)

    tokens.append('METHOD_END')
    return ' '.join(tokens)
