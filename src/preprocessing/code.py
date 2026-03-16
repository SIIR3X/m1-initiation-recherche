"""Expose the public preprocessing API."""

from __future__ import annotations

from src.preprocessing.code_tokens import is_vulnerable_tokens, tokenize_sql_flow


def preprocess(snippet: str) -> str:
    """Convert one method body to a token string."""
    tokens = tokenize_sql_flow(snippet)
    if not tokens:
        return ''
    return 'METHOD_START ' + ' '.join(tokens) + ' METHOD_END'


def is_structurally_vulnerable(snippet: str) -> bool:
    """Check if one method body executes tainted SQL."""
    return is_vulnerable_tokens(tokenize_sql_flow(snippet))
