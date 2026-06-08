"""Build line labels and line tags for vulnerable local SQL flows."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable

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
    BATCH_METHOD,
    COMMENT_BLOCK,
    COMMENT_LINE,
    EXEC_METHOD,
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
class ExprLineage:
    """Store one expression lineage."""

    sql: bool = False
    tainted: bool = False
    literal: bool = False
    lines: frozenset[int] = field(default_factory=frozenset)


@dataclass(frozen=True)
class FunctionLineAnalysis:
    """Store vulnerable lines and derived line tags."""

    vulnerable_lines: tuple[int, ...]
    line_tags: Dict[int, tuple[str, ...]]


EMPTY_LINEAGE = ExprLineage()


def _strip_comments_keep_lines(code: str) -> str:
    """Remove comments while keeping line count stable."""
    code = COMMENT_LINE.sub(' ', code)

    def _replace_block(match: re.Match[str]) -> str:
        text = match.group(0)
        newline_count = text.count('\n')
        return '\n' * newline_count if newline_count else ' '

    return COMMENT_BLOCK.sub(_replace_block, code)


def _body_line_to_function_line(function: Dict[str, Any], body_line_number: int) -> int:
    """Map one body line number to one function relative line number."""
    start_line = int(function.get('start_line', 1))
    body_start_line = int(function.get('body_start_line', start_line))
    return (body_start_line + body_line_number - 1) - start_line + 1


def _line_number_for_pos(code: str, pos: int) -> int:
    """Return the one based line number for one position."""
    return code.count('\n', 0, pos) + 1


def _merge_lineages(lineages: Iterable[ExprLineage]) -> ExprLineage:
    """Merge many lineages into one."""
    items = list(lineages)
    return ExprLineage(
        sql=any(item.sql for item in items),
        tainted=any(item.tainted for item in items),
        literal=bool(items) and all(item.literal for item in items),
        lines=frozenset().union(*(item.lines for item in items)),
    )


def _mark_sql_line(lineage: ExprLineage, line_number: int) -> ExprLineage:
    """Add the current line when one expression builds SQL."""
    if not lineage.sql:
        return lineage
    return ExprLineage(
        sql=lineage.sql,
        tainted=lineage.tainted,
        literal=lineage.literal,
        lines=frozenset(set(lineage.lines) | {line_number}),
    )


def _add_line_tags(line_tags: Dict[int, set[str]], line_number: int, *tags: str) -> None:
    """Attach one or more tags to one function line."""
    if not tags:
        return
    line_tags.setdefault(line_number, set()).update(tag for tag in tags if tag)


def _tag_multiline_assignment(
    function: Dict[str, Any],
    body: str,
    start_pos: int,
    end_pos: int,
    line_tags: Dict[int, set[str]],
) -> None:
    """Mark the start and continuation lines of one multiline assignment."""
    start_body_line = _line_number_for_pos(body, start_pos)
    end_body_line = _line_number_for_pos(body, end_pos)
    if end_body_line <= start_body_line:
        return

    start_function_line = _body_line_to_function_line(function, start_body_line)
    _add_line_tags(line_tags, start_function_line, 'LINE_SQL_ASSIGN_START')

    for body_line_number in range(start_body_line + 1, end_body_line + 1):
        function_line = _body_line_to_function_line(function, body_line_number)
        _add_line_tags(line_tags, function_line, 'LINE_SQL_CONTINUATION')


def _expr_lineage(
    expr: str,
    var_lineage: Dict[str, ExprLineage],
    builder_lineage: Dict[str, ExprLineage],
) -> ExprLineage:
    """Read one expression lineage."""
    expr = strip_wrapping_parens(expr)

    if not expr:
        return EMPTY_LINEAGE

    if expr == 'null' or is_literalish(expr):
        literal = string_literal_value(expr)
        if literal is None:
            return ExprLineage(literal=True)
        return ExprLineage(sql=contains_sql(literal), literal=True)

    direct_var = SIMPLE_VAR.fullmatch(expr)
    if direct_var:
        return var_lineage.get(direct_var.group(0), EMPTY_LINEAGE)

    call_passthrough = re.fullmatch(
        r'(\w+)\.(?:trim|strip|stripLeading|stripTrailing|toLowerCase|toUpperCase)\(\s*\)',
        expr,
    )
    if call_passthrough:
        return var_lineage.get(call_passthrough.group(1), EMPTY_LINEAGE)

    to_string = re.fullmatch(r'(\w+)\.toString\(\s*\)', expr)
    if to_string:
        name = to_string.group(1)
        return builder_lineage.get(name, var_lineage.get(name, EMPTY_LINEAGE))

    format_call = re.fullmatch(r'String\s*\.\s*format\s*\((.*)\)\s*', expr, re.DOTALL)
    if format_call:
        args = [part for part in split_top_level(format_call.group(1), ',') if part]
        if not args:
            return EMPTY_LINEAGE
        base = _expr_lineage(args[0], var_lineage, builder_lineage)
        extras = [_expr_lineage(arg, var_lineage, builder_lineage) for arg in args[1:]]
        dynamic_piece = any(not item.literal for item in extras)
        merged = _merge_lineages([base] + extras)
        return ExprLineage(
            sql=merged.sql,
            tainted=merged.tainted or dynamic_piece,
            literal=merged.literal and not dynamic_piece,
            lines=merged.lines,
        )

    qmark = find_top_level(expr, '?')
    if qmark != -1:
        branches = expr[qmark + 1 :]
        colon = find_top_level(branches, ':')
        if colon != -1:
            true_lineage = _expr_lineage(branches[:colon], var_lineage, builder_lineage)
            false_lineage = _expr_lineage(branches[colon + 1 :], var_lineage, builder_lineage)
            return _merge_lineages([true_lineage, false_lineage])

    parts = [part for part in split_top_level(expr, '+') if part]
    if len(parts) > 1:
        items = [_expr_lineage(part, var_lineage, builder_lineage) for part in parts]
        dynamic_piece = any(not item.literal for item in items)
        merged = _merge_lineages(items)
        return ExprLineage(
            sql=merged.sql,
            tainted=merged.tainted or dynamic_piece,
            literal=merged.literal and not dynamic_piece,
            lines=merged.lines,
        )

    return EMPTY_LINEAGE


def _is_direct_alias(expr: str) -> bool:
    """Return True for a direct alias assignment."""
    expr = strip_wrapping_parens(expr)
    if SIMPLE_VAR.fullmatch(expr):
        return True
    return bool(re.fullmatch(r'(\w+)\.toString\(\s*\)', expr))


def _is_ternary_alias(expr: str) -> bool:
    """Return True for a ternary alias assignment."""
    expr = strip_wrapping_parens(expr)
    qmark = find_top_level(expr, '?')
    if qmark == -1:
        return False
    return find_top_level(expr[qmark + 1 :], ':') != -1


def _uses_sql_reference(
    expr: str,
    var_lineage: Dict[str, ExprLineage],
    builder_lineage: Dict[str, ExprLineage],
) -> bool:
    """Return True when one expression reuses one SQL value."""
    expr = strip_wrapping_parens(expr)
    for name in re.findall(r'\b[A-Za-z_]\w*\b', expr):
        if var_lineage.get(name, EMPTY_LINEAGE).sql:
            return True
        if builder_lineage.get(name, EMPTY_LINEAGE).sql:
            return True
    return False


def analyze_function_lines(function: Dict[str, Any]) -> FunctionLineAnalysis:
    """Analyze one vulnerable function and expose line tags."""
    body = _strip_comments_keep_lines(function['body'])
    var_lineage: Dict[str, ExprLineage] = {}
    builder_lineage: Dict[str, ExprLineage] = {}
    prep_tainted: Dict[str, bool] = {}
    prep_source_lines: Dict[str, frozenset[int]] = {}
    prep_sink_lines: Dict[str, set[int]] = {}
    batch_source_lines: Dict[str, frozenset[int]] = {}
    batch_sink_lines: Dict[str, set[int]] = {}
    vulnerable_lines: set[int] = set()
    line_tags: Dict[int, set[str]] = {}

    decl_starts = {match.start(1) for match in STRING_DECL.finditer(body)}
    typed_preps = {match.group(1) for match in PREP_STMT_NULL_DECL.finditer(body)}

    events = []
    for match in STRING_DECL.finditer(body):
        events.append((match.start(), 'string_decl', match))
    for match in STRING_ASSIGN.finditer(body):
        if match.start(1) in decl_starts:
            continue
        events.append((match.start(), 'string_assign', match))
    for match in SB_DECL.finditer(body):
        events.append((match.start(), 'sb_decl', match))
    for match in SB_APPEND.finditer(body):
        events.append((match.start(), 'sb_append', match))
    for match in PREP_STMT_DECL.finditer(body):
        events.append((match.start(), 'prep_decl', match))
    for match in PREP_STMT_ASSIGN.finditer(body):
        if match.group(1) in typed_preps:
            events.append((match.start(), 'prep_assign', match))
    for match in BATCH_METHOD.finditer(body):
        events.append((match.start(), 'batch', match))
    for match in EXEC_METHOD.finditer(body):
        events.append((match.start(), 'exec', match))
    events.sort(key=lambda item: item[0])

    for pos, kind, match in events:
        line_number = _body_line_to_function_line(function, _line_number_for_pos(body, pos))

        if kind in {'string_decl', 'string_assign'}:
            name = match.group(1)
            expr = match.group(2)
            lineage = _expr_lineage(expr, var_lineage, builder_lineage)
            var_lineage[name] = _mark_sql_line(lineage, line_number)

            if lineage.sql:
                _add_line_tags(
                    line_tags,
                    line_number,
                    'LINE_SQL_ASSIGN',
                    'LINE_SQL_TAINTED' if lineage.tainted else 'LINE_SQL_SAFE',
                )
                if _uses_sql_reference(expr, var_lineage, builder_lineage):
                    _add_line_tags(line_tags, line_number, 'LINE_SQL_FROM_SQL_REF')
            elif lineage.tainted:
                _add_line_tags(line_tags, line_number, 'LINE_SQL_FRAGMENT')

            if _is_direct_alias(expr):
                _add_line_tags(line_tags, line_number, 'LINE_ALIAS_ASSIGN')
            if _is_ternary_alias(expr):
                _add_line_tags(line_tags, line_number, 'LINE_ALIAS_ASSIGN', 'LINE_TERNARY_ALIAS')

            _tag_multiline_assignment(function, body, match.start(), match.end(), line_tags)
            continue

        if kind == 'sb_decl':
            name = match.group(1)
            arg = balanced_arg(body, match.end() - 1)
            lineage = _expr_lineage(arg, var_lineage, builder_lineage)
            next_lineage = _mark_sql_line(lineage, line_number)
            builder_lineage[name] = next_lineage

            _add_line_tags(line_tags, line_number, 'LINE_BUILDER_DECL')
            if next_lineage.sql:
                _add_line_tags(line_tags, line_number, 'LINE_BUILDER_SQL')
            if next_lineage.tainted:
                _add_line_tags(line_tags, line_number, 'LINE_BUILDER_TAINTED')
            elif next_lineage.sql:
                _add_line_tags(line_tags, line_number, 'LINE_BUILDER_SAFE')
            continue

        if kind == 'sb_append':
            name = match.group(1)
            arg = balanced_arg(body, match.end() - 1)
            current = builder_lineage.get(name, EMPTY_LINEAGE)
            arg_lineage = _expr_lineage(arg, var_lineage, builder_lineage)
            next_lineage = ExprLineage(
                sql=current.sql or arg_lineage.sql,
                tainted=current.tainted or arg_lineage.tainted or not arg_lineage.literal,
                literal=current.literal and arg_lineage.literal,
                lines=frozenset(set(current.lines) | set(arg_lineage.lines)),
            )
            builder_lineage[name] = _mark_sql_line(next_lineage, line_number)

            _add_line_tags(line_tags, line_number, 'LINE_BUILDER_APPEND')
            if arg_lineage.tainted:
                _add_line_tags(line_tags, line_number, 'LINE_BUILDER_APPEND_TAINTED')
            elif arg_lineage.sql:
                _add_line_tags(line_tags, line_number, 'LINE_BUILDER_APPEND_SQL')
            elif arg_lineage.literal:
                _add_line_tags(line_tags, line_number, 'LINE_BUILDER_APPEND_LITERAL')

            if builder_lineage[name].sql:
                _add_line_tags(line_tags, line_number, 'LINE_BUILDER_SQL')
            if builder_lineage[name].tainted:
                _add_line_tags(line_tags, line_number, 'LINE_BUILDER_TAINTED')
            continue

        if kind in {'prep_decl', 'prep_assign'}:
            prep_var = match.group(1)
            arg = balanced_arg(body, match.end() - 1)
            lineage = _expr_lineage(arg, var_lineage, builder_lineage)
            is_tainted = lineage.sql and lineage.tainted
            prep_tainted[prep_var] = is_tainted
            prep_source_lines[prep_var] = lineage.lines
            prep_sink_lines[prep_var] = {line_number} if is_tainted else set()

            _add_line_tags(line_tags, line_number, 'LINE_PREPARE')
            if lineage.sql:
                _add_line_tags(
                    line_tags,
                    line_number,
                    'LINE_PREPARE_TAINTED' if is_tainted else 'LINE_PREPARE_SAFE',
                )

            if is_tainted:
                vulnerable_lines.add(line_number)
                vulnerable_lines.update(lineage.lines)
            continue

        if kind == 'batch':
            stmt_var = match.group(1)
            arg = balanced_arg(body, match.end() - 1).strip()
            _add_line_tags(line_tags, line_number, 'LINE_BATCH')

            if arg:
                lineage = _expr_lineage(arg, var_lineage, builder_lineage)
                if lineage.sql:
                    _add_line_tags(
                        line_tags,
                        line_number,
                        'LINE_BATCH_TAINTED' if lineage.tainted else 'LINE_BATCH_SAFE',
                    )
                if lineage.sql and lineage.tainted:
                    batch_source_lines[stmt_var] = lineage.lines
                    batch_sink_lines[stmt_var] = {line_number}
                    vulnerable_lines.add(line_number)
                    vulnerable_lines.update(lineage.lines)
                continue

            if prep_tainted.get(stmt_var, False):
                batch_source_lines[stmt_var] = prep_source_lines.get(stmt_var, frozenset())
                batch_sink_lines[stmt_var] = set(prep_sink_lines.get(stmt_var, set()))
                _add_line_tags(line_tags, line_number, 'LINE_BATCH_TAINTED_PREPARED')
            continue

        stmt_var = match.group(1)
        arg = balanced_arg(body, match.end() - 1).strip()
        _add_line_tags(line_tags, line_number, 'LINE_EXEC')

        if arg:
            lineage = _expr_lineage(arg, var_lineage, builder_lineage)
            if lineage.sql:
                _add_line_tags(
                    line_tags,
                    line_number,
                    'LINE_EXEC_TAINTED' if lineage.tainted else 'LINE_EXEC_SAFE',
                )
            elif lineage.tainted:
                _add_line_tags(line_tags, line_number, 'LINE_EXEC_FRAGMENT')

            if lineage.sql and lineage.tainted:
                vulnerable_lines.add(line_number)
                vulnerable_lines.update(lineage.lines)
            continue

        if prep_tainted.get(stmt_var, False):
            _add_line_tags(line_tags, line_number, 'LINE_EXEC_TAINTED_PREPARED')
            vulnerable_lines.add(line_number)
            vulnerable_lines.update(prep_source_lines.get(stmt_var, frozenset()))
            vulnerable_lines.update(prep_sink_lines.get(stmt_var, set()))
            continue

        if stmt_var in prep_tainted:
            _add_line_tags(line_tags, line_number, 'LINE_EXEC_SAFE_PREPARED')
            continue

        if stmt_var in batch_source_lines:
            _add_line_tags(line_tags, line_number, 'LINE_EXEC_BATCH_TAINTED')
            vulnerable_lines.add(line_number)
            vulnerable_lines.update(batch_source_lines.get(stmt_var, frozenset()))
            vulnerable_lines.update(batch_sink_lines.get(stmt_var, set()))

    frozen_tags = {line: tuple(sorted(tags)) for line, tags in sorted(line_tags.items())}
    return FunctionLineAnalysis(
        vulnerable_lines=tuple(sorted(vulnerable_lines)),
        line_tags=frozen_tags,
    )


def vulnerable_function_lines(function: Dict[str, Any]) -> list[int]:
    """Return vulnerable line numbers for one vulnerable function."""
    return list(analyze_function_lines(function).vulnerable_lines)
