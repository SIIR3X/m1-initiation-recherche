"""Store helper functions for preprocessing."""

from __future__ import annotations

from typing import List

from src.preprocessing.code_patterns import (
    CHAR_LITERAL,
    COMMENT_BLOCK,
    COMMENT_LINE,
    NUMBER_LITERAL,
    SQL_KEYWORDS,
    STRING_LITERAL,
)


def strip_comments(code: str) -> str:
    """Remove comments from code."""
    code = COMMENT_LINE.sub(' ', code)
    code = COMMENT_BLOCK.sub(' ', code)
    return code


def balanced_arg(code: str, open_pos: int) -> str:
    """Read one balanced argument list."""
    depth = 0
    index = open_pos

    while index < len(code):
        char = code[index]
        if char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
            if depth == 0:
                return code[open_pos + 1 : index]
        elif char == '"' and (index == 0 or code[index - 1] != '\\'):
            index += 1
            while index < len(code):
                if code[index] == '"' and code[index - 1] != '\\':
                    break
                index += 1
        index += 1

    return code[open_pos + 1 :]


def find_top_level(expr: str, needle: str) -> int:
    """Find one top level character."""
    depth = 0
    in_string = False

    for index, char in enumerate(expr):
        if in_string:
            if char == '"' and expr[index - 1] != '\\':
                in_string = False
            continue
        if char == '"':
            in_string = True
            continue
        if char in '([{':
            depth += 1
            continue
        if char in ')]}':
            depth = max(0, depth - 1)
            continue
        if depth == 0 and char == needle:
            return index

    return -1


def split_top_level(expr: str, needle: str) -> List[str]:
    """Split on one top level character."""
    parts: List[str] = []
    depth = 0
    in_string = False
    start = 0

    for index, char in enumerate(expr):
        if in_string:
            if char == '"' and expr[index - 1] != '\\':
                in_string = False
            continue
        if char == '"':
            in_string = True
            continue
        if char in '([{':
            depth += 1
            continue
        if char in ')]}':
            depth = max(0, depth - 1)
            continue
        if depth == 0 and char == needle:
            parts.append(expr[start:index].strip())
            start = index + 1

    tail = expr[start:].strip()
    if tail or parts:
        parts.append(tail)
    return parts


def strip_wrapping_parens(expr: str) -> str:
    """Remove one full outer pair of parentheses."""
    expr = expr.strip()

    while expr.startswith('(') and expr.endswith(')'):
        depth = 0
        balanced = True
        for index, char in enumerate(expr):
            if char == '(':
                depth += 1
            elif char == ')':
                depth -= 1
                if depth == 0 and index != len(expr) - 1:
                    balanced = False
                    break
        if not balanced or depth != 0:
            break
        expr = expr[1:-1].strip()

    return expr


def string_literal_value(expr: str) -> str | None:
    """Return the value of one string literal."""
    expr = expr.strip()
    if STRING_LITERAL.fullmatch(expr):
        return expr[1:-1]
    return None


def contains_sql(text: str) -> bool:
    """Check if text looks like SQL."""
    return bool(SQL_KEYWORDS.search(text))


def is_literalish(expr: str) -> bool:
    """Check if an expression is a plain literal."""
    expr = expr.strip()
    if not expr:
        return True
    if expr == 'null' or expr in ('true', 'false'):
        return True
    if STRING_LITERAL.fullmatch(expr):
        return True
    if CHAR_LITERAL.fullmatch(expr):
        return True
    if NUMBER_LITERAL.fullmatch(expr):
        return True
    return False
