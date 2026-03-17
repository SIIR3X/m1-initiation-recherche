"""Store state tracking for preprocessing."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Tuple

from src.preprocessing.code_helpers import (
    balanced_arg,
    contains_sql,
    find_top_level,
    is_literalish,
    split_top_level,
    string_literal_value,
    strip_wrapping_parens,
)
from src.preprocessing.code_patterns import (
    PREP_STMT_ASSIGN,
    PREP_STMT_DECL,
    PREP_STMT_NULL_DECL,
    SB_APPEND,
    SB_DECL,
    SIMPLE_VAR,
    STRING_ASSIGN,
    STRING_DECL,
)


@dataclass(frozen=True)
class ExprState:
    """Store one expression state."""

    sql: bool = False
    tainted: bool = False
    literal: bool = False


EMPTY_STATE = ExprState()


def merge_states(states: List[ExprState]) -> ExprState:
    """Merge many states into one state."""
    return ExprState(
        sql=any(state.sql for state in states),
        tainted=any(state.tainted for state in states),
        literal=bool(states) and all(state.literal for state in states),
    )


def expr_state(
    expr: str,
    var_state: Dict[str, ExprState],
    builder_state: Dict[str, ExprState],
) -> ExprState:
    """Read the state of one expression."""
    expr = strip_wrapping_parens(expr)

    if not expr:
        return EMPTY_STATE

    if expr == 'null' or is_literalish(expr):
        literal = string_literal_value(expr)
        if literal is None:
            return ExprState(literal=True)
        return ExprState(sql=contains_sql(literal), tainted=False, literal=True)

    direct_var = SIMPLE_VAR.fullmatch(expr)
    if direct_var:
        return var_state.get(direct_var.group(0), EMPTY_STATE)

    call_passthrough = re.fullmatch(
        r'(\w+)\.(?:trim|strip|stripLeading|stripTrailing|toLowerCase|toUpperCase)\(\s*\)',
        expr,
    )
    if call_passthrough:
        return var_state.get(call_passthrough.group(1), EMPTY_STATE)

    to_string = re.fullmatch(r'(\w+)\.toString\(\s*\)', expr)
    if to_string:
        name = to_string.group(1)
        return builder_state.get(name, var_state.get(name, EMPTY_STATE))

    format_call = re.fullmatch(r'String\s*\.\s*format\s*\((.*)\)\s*', expr, re.DOTALL)
    if format_call:
        args = [part for part in split_top_level(format_call.group(1), ',') if part]
        if not args:
            return EMPTY_STATE
        base = expr_state(args[0], var_state, builder_state)
        extra_states = [expr_state(arg, var_state, builder_state) for arg in args[1:]]
        dynamic_piece = any(not state.literal for state in extra_states)
        merged = merge_states([base] + extra_states)
        return ExprState(
            sql=merged.sql,
            tainted=merged.tainted or dynamic_piece,
            literal=merged.literal and not dynamic_piece,
        )

    qmark = find_top_level(expr, '?')
    if qmark != -1:
        branches = expr[qmark + 1 :]
        colon = find_top_level(branches, ':')
        if colon != -1:
            true_state = expr_state(branches[:colon], var_state, builder_state)
            false_state = expr_state(branches[colon + 1 :], var_state, builder_state)
            return merge_states([true_state, false_state])

    parts = [part for part in split_top_level(expr, '+') if part]
    if len(parts) > 1:
        states = [expr_state(part, var_state, builder_state) for part in parts]
        dynamic_piece = any(not state.literal for state in states)
        merged = merge_states(states)
        return ExprState(
            sql=merged.sql,
            tainted=merged.tainted or dynamic_piece,
            literal=merged.literal and not dynamic_piece,
        )

    return EMPTY_STATE


def _remember_state(target: Dict[str, ExprState], name: str, state: ExprState) -> bool:
    current = target.get(name)
    if current == state:
        return False
    if not state.sql and not state.tainted and not state.literal and current is None:
        return False
    target[name] = state
    return True


def build_maps(code: str) -> Tuple[Dict[str, ExprState], Dict[str, ExprState], Dict[str, bool]]:
    """Build state maps for one code snippet."""
    var_state: Dict[str, ExprState] = {}
    builder_state: Dict[str, ExprState] = {}
    prep_taint: Dict[str, bool] = {}

    for _ in range(6):
        changed = False

        for match in STRING_DECL.finditer(code):
            changed |= _remember_state(
                var_state,
                match.group(1),
                expr_state(match.group(2), var_state, builder_state),
            )

        decl_starts = {match.start(1) for match in STRING_DECL.finditer(code)}
        for match in STRING_ASSIGN.finditer(code):
            if match.start(1) in decl_starts:
                continue
            changed |= _remember_state(
                var_state,
                match.group(1),
                expr_state(match.group(2), var_state, builder_state),
            )

        for match in SB_DECL.finditer(code):
            name = match.group(1)
            init_state = expr_state(balanced_arg(code, match.end() - 1), var_state, builder_state)
            changed |= _remember_state(builder_state, name, init_state)

        for match in SB_APPEND.finditer(code):
            name = match.group(1)
            arg = balanced_arg(code, match.end() - 1)
            current = builder_state.get(name, EMPTY_STATE)
            arg_state = expr_state(arg, var_state, builder_state)
            next_state = ExprState(
                sql=current.sql or arg_state.sql,
                tainted=current.tainted or arg_state.tainted or not arg_state.literal,
                literal=current.literal and arg_state.literal,
            )
            changed |= _remember_state(builder_state, name, next_state)

        for match in PREP_STMT_DECL.finditer(code):
            prep_var = match.group(1)
            sql_arg = balanced_arg(code, match.end() - 1)
            prep_state = expr_state(sql_arg, var_state, builder_state)
            if prep_taint.get(prep_var) != prep_state.tainted:
                prep_taint[prep_var] = prep_state.tainted
                changed = True

        typed_preps = {match.group(1) for match in PREP_STMT_NULL_DECL.finditer(code)}
        for match in PREP_STMT_ASSIGN.finditer(code):
            prep_var = match.group(1)
            if prep_var not in typed_preps:
                continue
            sql_arg = balanced_arg(code, match.end() - 1)
            prep_state = expr_state(sql_arg, var_state, builder_state)
            if prep_taint.get(prep_var) != prep_state.tainted:
                prep_taint[prep_var] = prep_state.tainted
                changed = True

        if not changed:
            break

    return var_state, builder_state, prep_taint
