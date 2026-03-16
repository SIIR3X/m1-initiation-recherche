"""Store token extraction for preprocessing."""

from __future__ import annotations

from typing import Dict, List, Tuple

from src.preprocessing.code_helpers import balanced_arg, strip_comments
from src.preprocessing.code_patterns import (
    BATCH_METHOD,
    EXEC_METHOD,
    PREP_STMT_ASSIGN,
    PREP_STMT_DECL,
    SETTER,
    STRING_ASSIGN,
    STRING_DECL,
    STRUCTURAL_TOKENS,
    VULNERABLE_TOKENS,
    SB_DECL,
)
from src.preprocessing.code_state import ExprState, build_maps, expr_state


def _classify_payload(
    expr: str,
    var_state: Dict[str, ExprState],
    builder_state: Dict[str, ExprState],
) -> str:
    state = expr_state(expr, var_state, builder_state)
    if state.sql:
        return 'TAINTED' if state.tainted else 'SAFE'
    return 'UNKNOWN'


def tokenize_sql_flow(snippet: str) -> List[str]:
    """Extract structural tokens from one method body."""
    snippet = strip_comments(snippet)
    var_state, builder_state, prep_taint = build_maps(snippet)

    events: List[Tuple[int, str]] = []
    batch_taint: Dict[str, bool] = {}

    decl_starts = {match.start(1) for match in STRING_DECL.finditer(snippet)}
    for match in STRING_DECL.finditer(snippet):
        state = var_state.get(match.group(1))
        if state and state.sql:
            token = 'SQL_STRING_TAINTED' if state.tainted else 'SQL_STRING_SAFE'
            events.append((match.start(), token))

    for match in STRING_ASSIGN.finditer(snippet):
        if match.start(1) in decl_starts:
            continue
        state = var_state.get(match.group(1))
        if state and state.sql:
            token = 'SQL_STRING_TAINTED' if state.tainted else 'SQL_STRING_SAFE'
            events.append((match.start(), token))

    for match in SB_DECL.finditer(snippet):
        state = builder_state.get(match.group(1))
        if state and state.sql:
            token = 'SQL_STRING_TAINTED' if state.tainted else 'SQL_STRING_SAFE'
            events.append((match.start(), token))

    emitted_prepares: set[str] = set()
    for match in PREP_STMT_DECL.finditer(snippet):
        prep_var = match.group(1)
        token = 'PREPARE_TAINTED' if prep_taint.get(prep_var, False) else 'PREPARE_SAFE'
        events.append((match.start(), token))
        emitted_prepares.add(prep_var)

    for match in PREP_STMT_ASSIGN.finditer(snippet):
        prep_var = match.group(1)
        if prep_var in emitted_prepares:
            continue
        token = 'PREPARE_TAINTED' if prep_taint.get(prep_var, False) else 'PREPARE_SAFE'
        events.append((match.start(), token))
        emitted_prepares.add(prep_var)

    for match in SETTER.finditer(snippet):
        events.append((match.start(), 'BIND_PARAM'))

    for match in BATCH_METHOD.finditer(snippet):
        stmt_var = match.group(1)
        arg = balanced_arg(snippet, match.end() - 1).strip()

        if not arg:
            token = 'BATCH_TAINTED' if prep_taint.get(stmt_var, False) else 'BATCH_SAFE'
            batch_taint[stmt_var] = prep_taint.get(stmt_var, False)
        else:
            payload = _classify_payload(arg, var_state, builder_state)
            if payload == 'TAINTED':
                token = 'BATCH_TAINTED'
                batch_taint[stmt_var] = True
            elif payload == 'SAFE':
                token = 'BATCH_SAFE'
                batch_taint.setdefault(stmt_var, False)
            else:
                token = 'EXEC_UNKNOWN'
        events.append((match.start(), token))

    for match in EXEC_METHOD.finditer(snippet):
        stmt_var = match.group(1)
        arg = balanced_arg(snippet, match.end() - 1).strip()

        if not arg:
            if stmt_var in prep_taint:
                token = 'EXEC_TAINTED' if prep_taint[stmt_var] else 'EXEC_SAFE'
            elif stmt_var in batch_taint:
                token = 'EXEC_TAINTED' if batch_taint[stmt_var] else 'EXEC_SAFE'
            else:
                token = 'EXEC_UNKNOWN'
        else:
            payload = _classify_payload(arg, var_state, builder_state)
            if payload == 'TAINTED':
                token = 'EXEC_TAINTED'
            elif payload == 'SAFE':
                token = 'EXEC_SAFE'
            else:
                token = 'EXEC_UNKNOWN'

        events.append((match.start(), token))

    events.sort(key=lambda item: item[0])
    tokens = [token for _, token in events if token in STRUCTURAL_TOKENS]

    if not tokens:
        return []

    if not any(token.startswith('EXEC_') for token in tokens):
        tokens.append('NO_SQL_EXEC')

    return tokens


def is_vulnerable_tokens(tokens: List[str]) -> bool:
    """Check if one token list is vulnerable."""
    return any(token in VULNERABLE_TOKENS for token in tokens)
