"""Build synthetic code snippets for augmentation."""

from __future__ import annotations

import random
from typing import Callable, Dict, List

from src.dataset.augmentation_data import (
    ALIAS_VARS,
    COLUMNS,
    CONN_VARS,
    NOISE_BLOCKS,
    PREP_VARS,
    RS_VARS,
    SAFE_LITERAL_SQL,
    SOURCE_BLOCKS,
    SQL_VARS,
    STATIC_EXEC_SQL,
    STMT_VARS,
    TABLES,
    TEMP_VARS,
    VALUE_VARS,
)

Context = Dict[str, str]
SnippetBuilder = Callable[[random.Random, Context], str]


def _fill(template: str, **ctx: str) -> str:
    return template.format(**ctx)


def build_context(rng: random.Random, index: int) -> Context:
    """Build one random context."""
    table = rng.choice(TABLES)
    column = rng.choice(COLUMNS)
    value_var = rng.choice(VALUE_VARS)
    temp_var = rng.choice([name for name in TEMP_VARS if name != value_var])
    return {
        'index': str(index),
        'table': table,
        'column': column,
        'value_var': value_var,
        'temp_var': temp_var,
        'sql_var': rng.choice(SQL_VARS),
        'sql_var_alt': rng.choice(ALIAS_VARS),
        'conn_var': rng.choice(CONN_VARS),
        'stmt_var': rng.choice(STMT_VARS),
        'prep_var': rng.choice(PREP_VARS),
        'rs_var': rng.choice(RS_VARS),
        'env_key': f'{table.upper()}_{column.upper()}',
        'string_safe_sql': rng.choice(SAFE_LITERAL_SQL).format(table=table, column=column),
        'static_exec_sql': rng.choice(STATIC_EXEC_SQL).format(table=table),
    }


def _build_noise_lines(rng: random.Random, ctx: Context) -> List[str]:
    lines: List[str] = []
    if rng.random() < 0.45:
        lines.append(_fill(rng.choice(NOISE_BLOCKS), **ctx))
    if rng.random() < 0.15:
        lines.append(_fill(rng.choice(NOISE_BLOCKS), **ctx))
    return lines


def _build_source_lines(rng: random.Random, ctx: Context) -> List[str]:
    lines = [_fill(rng.choice(SOURCE_BLOCKS), **ctx)]
    if rng.random() < 0.35:
        lines.append(
            'String {temp_var} = {value_var} == null ? "" : {value_var}.trim();'.format(**ctx)
        )
        alias_ctx = dict(ctx)
        alias_ctx['value_var'] = alias_ctx['temp_var']
        lines.append('String {temp_var}Alias = {value_var};'.format(**alias_ctx))
    return lines


def _wrap_body(rng: random.Random, lines: List[str], ctx: Context) -> str:
    block = '\n'.join(_build_noise_lines(rng, ctx) + lines + _build_noise_lines(rng, ctx))
    wrapper = rng.choice(['plain', 'try', 'guard'])

    if wrapper == 'try':
        return (
            'Connection {conn_var} = null;\n'
            'try {{\n'
            '{block}\n'
            '}} catch (SQLException ex) {{\n'
            '    log(ex);\n'
            '}}'
        ).format(block=block, **ctx)

    if wrapper == 'guard':
        return (
            'boolean enabled = true;\n'
            'if (enabled) {{\n'
            '    touch("guard");\n'
            '}}\n'
            '{block}'
        ).format(block=block)

    return block


def _plain_body(lines: List[str]) -> str:
    """Join lines without wrappers."""
    return '\n'.join(lines)


def _safe_prepared_inline(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement("{string_safe_sql}");'.format(**ctx),
        '{prep_var}.setString(1, {value_var});'.format(**ctx),
        '{rs_var} = {prep_var}.executeQuery();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_prepared_sql_var(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "{string_safe_sql}";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement({sql_var});'.format(**ctx),
        '{prep_var}.setString(1, {value_var});'.format(**ctx),
        '{prep_var}.executeUpdate();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_static_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{stmt_var}.executeQuery("{static_exec_sql}");'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_tainted_declared_not_executed(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var_alt} = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String {sql_var} = "{string_safe_sql}";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement({sql_var});'.format(**ctx),
        '{prep_var}.setString(1, {value_var});'.format(**ctx),
        '{prep_var}.executeQuery();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_prepare_tainted_but_not_executed(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "delete from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement({sql_var});'.format(**ctx),
        'audit({sql_var});'.format(**ctx),
        'return;',
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_no_exec_sql_var(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'cache.put("{column}", {sql_var});'.format(**ctx),
        'return {sql_var};'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_batch_prepared(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "insert into {table} ({column}) values (?)";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement({sql_var});'.format(**ctx),
        '{prep_var}.setString(1, {value_var});'.format(**ctx),
        '{prep_var}.addBatch();'.format(**ctx),
        '{prep_var}.executeBatch();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_mixed_safe_only(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var_alt} = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String {sql_var} = "{string_safe_sql}";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement({sql_var});'.format(**ctx),
        '{prep_var}.setString(1, {value_var});'.format(**ctx),
        '{prep_var}.executeQuery();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{stmt_var}.executeQuery("{static_exec_sql}");'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_multiline_prepared_sql(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        (
            'String {sql_var} =\n'
            '    "select id, {column} " +\n'
            '    "from {table} " +\n'
            '    "where {column} = ? " +\n'
            '    "order by id";'
        ).format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement({sql_var});'.format(**ctx),
        '{prep_var}.setString(1, {value_var});'.format(**ctx),
        '{prep_var}.executeQuery();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_prepared_two_binds(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "update {table} set status = ? where {column} = ?";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement({sql_var});'.format(**ctx),
        '{prep_var}.setString(1, "ACTIVE");'.format(**ctx),
        '{prep_var}.setString(2, {value_var});'.format(**ctx),
        '{prep_var}.executeUpdate();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_prepared_three_binds(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        (
            'String {sql_var} = '
            '"insert into {table} ({column}, status, owner) values (?, ?, ?)";'
        ).format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement({sql_var});'.format(**ctx),
        '{prep_var}.setString(1, {value_var});'.format(**ctx),
        '{prep_var}.setString(2, "ACTIVE");'.format(**ctx),
        '{prep_var}.setString(3, "system");'.format(**ctx),
        '{prep_var}.executeUpdate();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_multiline_prepared_two_binds(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        (
            'String {sql_var} =\n'
            '    "select id, {column} " +\n'
            '    "from {table} " +\n'
            '    "where {column} = ? " +\n'
            '    "and status = ? " +\n'
            '    "order by id";'
        ).format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement({sql_var});'.format(**ctx),
        '{prep_var}.setString(1, {value_var});'.format(**ctx),
        '{prep_var}.setString(2, "ACTIVE");'.format(**ctx),
        '{prep_var}.executeQuery();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_tainted_noise_then_literal_exec(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "delete from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String {sql_var_alt} = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String candidateSql = "update {table} set status = 1 where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{stmt_var}.executeQuery("{static_exec_sql}");'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _safe_single_bind_update(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String {sql_var} = "delete from {table} where {column} = ?";'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement({sql_var});'.format(**ctx),
        '{prep_var}.setInt(1, recordId);'.format(**ctx),
        '{prep_var}.executeUpdate();'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_concat_without_exec(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String {sql_var} = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'return {sql_var};'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_batch_loop_return_length(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String {sql_var} = "insert into {table} ({column}, status) " + "values (?, ?)";'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement({sql_var});'.format(**ctx),
        'for (String entry : values) {',
        '    String cleaned = entry == null ? "" : entry.trim();',
        '    {prep_var}.setString(1, cleaned);'.format(**ctx),
        '    {prep_var}.setString(2, "ACTIVE");'.format(**ctx),
        '    {prep_var}.addBatch();'.format(**ctx),
        '}',
        'return {prep_var}.executeBatch().length;'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_builder_noise_then_literal_execute(rng: random.Random, ctx: Context) -> str:
    lines = [
        'StringBuilder {sql_var} = new StringBuilder("select * from {table} where {column} = \'");'.format(**ctx),
        '{sql_var}.append({value_var});'.format(**ctx),
        '{sql_var}.append("\'");'.format(**ctx),
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        '{stmt_var}.execute("select 1");'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_update_two_binds_return_rows(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String {sql_var} = "update {table} set {column} = ? where id = ?";'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement({sql_var});'.format(**ctx),
        '{prep_var}.setString(1, {value_var});'.format(**ctx),
        '{prep_var}.setInt(2, userId);'.format(**ctx),
        'int rows = {prep_var}.executeUpdate();'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_like_query_with_prefix_param(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String normalizedValue = {value_var} == null ? "example.com" : {value_var}.trim().toLowerCase();'.format(**ctx),
        'String querySql = "select id from {table} where {column} like ? order by id";'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement(querySql);'.format(**ctx),
        '{prep_var}.setString(1, "%" + normalizedValue);'.format(**ctx),
        'ResultSet {rs_var} = {prep_var}.executeQuery();'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_unsafe_noise_then_safe_query(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String unsafeSql = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String safeSql = "select id from {table} where id = ?";'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement(safeSql);'.format(**ctx),
        '{prep_var}.setInt(1, recordId);'.format(**ctx),
        'ResultSet {rs_var} = {prep_var}.executeQuery();'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_unsafe_noise_then_safe_update(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String unsafeSql = "delete from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String safeSql = "delete from {table} where id = ?";'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement(safeSql);'.format(**ctx),
        '{prep_var}.setInt(1, recordId);'.format(**ctx),
        'return {prep_var}.executeUpdate() > 0;'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_hidden_helpers_return_sql(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String leftPart = prefix == null ? "" : prefix.trim();',
        'String rightPart = suffix == null ? "" : suffix.trim();',
        'String querySql = "select * from {table} where {column} = \'" + leftPart + "\'" + rightPart;'.format(**ctx),
        'return querySql;',
    ]
    return _plain_body(lines)


def _safe_hidden_helpers_metadata_sql(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String safeRole = role == null ? "" : role.trim();',
        'String safeStatus = status == null ? "" : status.trim();',
        'String querySql = "select * " + "from {table} where role = \'" + safeRole + "\' and status = \'" + safeStatus + "\'";'.format(**ctx),
        'cache.put("sql", querySql);',
    ]
    return _plain_body(lines)


def _safe_direct_metadata_sql(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String querySql = "select * " + "from {table} where role = \'" + role + "\' and status = \'" + status + "\'";'.format(**ctx),
        'cache.put("sql", querySql);',
    ]
    return _plain_body(lines)


def _safe_concat_noise_then_literal_return(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String {sql_var} = "delete from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String auditMessage = "candidate=" + {sql_var};'.format(**ctx),
        'if (auditMessage.length() > 0) {',
        '    auditMessage = auditMessage.trim();',
        '}',
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.execute("select 1");'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_sql_var_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{rs_var} = {stmt_var}.executeQuery({sql_var});'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_multiline_alias_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        (
            "String {sql_var} =\n"
            "    \"select * \" +\n"
            "    \"from {table} \" +\n"
            "    \"where {column} = '\" + {value_var} + \"'\";"
        ).format(**ctx),
        'String {sql_var_alt} = {sql_var};'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{stmt_var}.executeQuery({sql_var_alt});'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_alias_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "delete from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String {sql_var_alt} = {sql_var};'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{stmt_var}.executeUpdate({sql_var_alt});'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_prepare_alias_chain_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String {sql_var_alt} = {sql_var};'.format(**ctx),
        'String finalSql = {sql_var_alt};'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement(finalSql);'.format(**ctx),
        '{prep_var}.executeQuery();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_builder_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'StringBuilder {sql_var} = new StringBuilder("select * from {table} where {column} = \'");'.format(**ctx),
        '{sql_var}.append({value_var});'.format(**ctx),
        '{sql_var}.append("\' order by id");'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{stmt_var}.executeQuery({sql_var}.toString());'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_prepared_order_suffix_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String baseSql = "select * from {table} where {column} = ? order by ";'.format(**ctx),
        'String {sql_var} = baseSql + {value_var};'.format(**ctx),
        'String finalSql = {sql_var};'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement(finalSql);'.format(**ctx),
        '{prep_var}.setString(1, {value_var});'.format(**ctx),
        '{prep_var}.executeQuery();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_format_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = String.format("select * from {table} where {column} = \'%s\'", {value_var});'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{stmt_var}.executeQuery({sql_var});'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_format_update_return_bool(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String effectiveValue = {value_var} == null ? "" : {value_var}.trim();'.format(**ctx),
        'String querySql = String.format("delete from {table} where {column} = \'%s\'", effectiveValue);'.format(**ctx),
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.executeUpdate(querySql) > 0;'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_format_update_rows_then_bool(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String effectiveValue = {value_var} == null ? "" : {value_var}.trim();'.format(**ctx),
        'String querySql = String.format("delete from {table} where {column} = \'%s\'", effectiveValue);'.format(**ctx),
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'int rows = {stmt_var}.executeUpdate(querySql);'.format(**ctx),
        'return rows > 0;',
    ]
    return _plain_body(lines)


def _vuln_multiline_batch_alias_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        (
            "String {sql_var} =\n"
            "    \"delete from {table} \" +\n"
            "    \"where {column} = '\" + {value_var} + \"'\";"
        ).format(**ctx),
        'String {sql_var_alt} = {sql_var};'.format(**ctx),
        '{stmt_var}.addBatch({sql_var_alt});'.format(**ctx),
        '{stmt_var}.executeBatch();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_prepare_tainted_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement({sql_var});'.format(**ctx),
        '{prep_var}.executeQuery();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_batch_tainted_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "update {table} set status = 1 where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{stmt_var}.addBatch({sql_var});'.format(**ctx),
        '{stmt_var}.executeBatch();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_reassign_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "select * from {table}";'.format(**ctx),
        '{sql_var} = {sql_var} + " where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{stmt_var}.executeQuery({sql_var});'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_direct_concat_execute(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{stmt_var}.executeQuery("select * from {table} where {column} = \'" + {value_var} + "\'");'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_safe_then_unsafe(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var_alt} = "{string_safe_sql}";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement({sql_var_alt});'.format(**ctx),
        '{prep_var}.setString(1, {value_var});'.format(**ctx),
        '{prep_var}.executeQuery();'.format(**ctx),
        'String {sql_var} = "delete from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{stmt_var}.executeUpdate({sql_var});'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_unsafe_then_safe(rng: random.Random, ctx: Context) -> str:
    lines = _build_source_lines(rng, ctx)
    lines.extend([
        'String {sql_var} = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'Connection {conn_var} = dataSource.getConnection();'.format(**ctx),
        'Statement {stmt_var} = {conn_var}.createStatement();'.format(**ctx),
        '{stmt_var}.executeQuery({sql_var});'.format(**ctx),
        'String {sql_var_alt} = "{string_safe_sql}";'.format(**ctx),
        'PreparedStatement {prep_var} = {conn_var}.prepareStatement({sql_var_alt});'.format(**ctx),
        '{prep_var}.setString(1, {value_var});'.format(**ctx),
        '{prep_var}.executeQuery();'.format(**ctx),
    ])
    return _wrap_body(rng, lines, ctx)


def _vuln_single_concat_query(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String {sql_var} = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'ResultSet {rs_var} = {stmt_var}.executeQuery({sql_var});'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_builder_query_result(rng: random.Random, ctx: Context) -> str:
    lines = [
        'StringBuilder {sql_var} = new StringBuilder("select * from {table} where {column} = \'");'.format(**ctx),
        '{sql_var}.append({value_var});'.format(**ctx),
        '{sql_var}.append("\' order by id");'.format(**ctx),
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'ResultSet {rs_var} = {stmt_var}.executeQuery({sql_var}.toString());'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_prepare_alias_query(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String {sql_var} = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String {sql_var_alt} = {sql_var};'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement({sql_var_alt});'.format(**ctx),
        '{prep_var}.executeQuery();'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_safe_then_unsafe_query(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String {sql_var_alt} = "select * from {table} where {column} = ?";'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement({sql_var_alt});'.format(**ctx),
        '{prep_var}.setString(1, ownerId);'.format(**ctx),
        'String {sql_var} = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'ResultSet {rs_var} = {stmt_var}.executeQuery({sql_var});'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_safe_then_unsafe_update_return_bool(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String safeSql = "delete from {table} where id = ?";'.format(**ctx),
        'String unsafeSql = "delete from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement(safeSql);'.format(**ctx),
        '{prep_var}.setInt(1, recordId);'.format(**ctx),
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.executeUpdate(unsafeSql) > 0;'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_batch_concat_execute(rng: random.Random, ctx: Context) -> str:
    lines = [
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'for (String entry : values) {',
        '    String cleaned = entry == null ? "" : entry.trim();',
        '    {stmt_var}.addBatch("update {table} set {column} = \'" + cleaned + "\'");'.format(**ctx),
        '}',
        '{stmt_var}.executeBatch();'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_batch_alias_loop_execute(rng: random.Random, ctx: Context) -> str:
    lines = [
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'for (String token : values) {',
        '    String {sql_var} = "delete from {table} where {column} = \'" + token + "\'";'.format(**ctx),
        '    {stmt_var}.addBatch({sql_var});'.format(**ctx),
        '}',
        '{stmt_var}.executeBatch();'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_prepared_order_alias_query(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String baseSql = "select * from {table} where {column} = ? order by ";'.format(**ctx),
        'String orderSql = baseSql + {value_var};'.format(**ctx),
        'String aliasSql = orderSql;'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement(aliasSql);'.format(**ctx),
        '{prep_var}.setString(1, category == null ? "" : category.trim());'.format(**ctx),
        'ResultSet {rs_var} = {prep_var}.executeQuery();'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_prepared_order_direct_query(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String baseSql = "select * from {table} where {column} = ? order by ";'.format(**ctx),
        'String orderSql = baseSql + {value_var};'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement(orderSql);'.format(**ctx),
        '{prep_var}.setString(1, category == null ? "" : category.trim());'.format(**ctx),
        'ResultSet {rs_var} = {prep_var}.executeQuery();'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_helper_chain_execute(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String baseSql = "select count(*) from {table} where {column} = \'" ;'.format(**ctx),
        'String cleaned = {value_var} == null ? "" : {value_var}.trim();'.format(**ctx),
        'String finalValue = cleaned + "\'";',
        'String querySql = baseSql + finalValue;',
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.execute(querySql);'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_hidden_helper_execute(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String ignoredValue = slug == null ? "" : slug.trim();',
        'String rawValue = {value_var} == null ? "" : {value_var}.trim();'.format(**ctx),
        'String querySql = "select count(*) from {table} where {column} = \'" + rawValue;'.format(**ctx),
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.execute(querySql);'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_no_sql_builder_profile(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String {temp_var} = {value_var} == null ? "guest" : {value_var}.trim();'.format(**ctx),
        'StringBuilder {sql_var} = new StringBuilder("profile-{index}-");'.format(**ctx),
        '{sql_var}.append({temp_var});'.format(**ctx),
        '{sql_var}.append("-suffix");'.format(**ctx),
        'return {sql_var}.toString();'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_no_sql_retry_window(rng: random.Random, ctx: Context) -> str:
    lines = [
        'int total = 0;',
        'for (int step = 0; step < limit; step++) {',
        '    total += baseDelay + step;',
        '}',
        'return total;',
    ]
    return _plain_body(lines)


def _safe_no_sql_metadata_map(rng: random.Random, ctx: Context) -> str:
    lines = [
        'Map<String, Integer> metadata = new HashMap<>();',
        'metadata.put("count-{index}", values == null ? 0 : values.size());'.format(**ctx),
        'if (metadata.isEmpty()) {',
        '    metadata.put("fallback", 1);',
        '}',
        'return metadata;',
    ]
    return _plain_body(lines)


def _safe_literal_execute_after_candidate_sql(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String candidateSql = "delete from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String auditMessage = "candidate=" + candidateSql;',
        'if (auditMessage.length() > 0) {',
        '    auditMessage = auditMessage.trim();',
        '}',
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.execute("select 1");'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_builder_noise_then_literal_count(rng: random.Random, ctx: Context) -> str:
    lines = [
        'StringBuilder builder = new StringBuilder("select * from {table} where {column} = \'");'.format(**ctx),
        'builder.append({value_var});'.format(**ctx),
        'builder.append("\'");',
        'String builtSql = builder.toString();',
        'if (builtSql.isEmpty()) {',
        '    return false;',
        '}',
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.execute("select count(*) from {table}");'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_prepared_order_with_literal_choice(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String normalizedValue = {value_var} == null ? "" : {value_var}.trim();'.format(**ctx),
        'String normalizedDirection = sortDirection == null ? "ASC" : sortDirection.trim().toUpperCase();',
        'String effectiveOrder = "DESC".equals(normalizedDirection) ? "DESC" : "ASC";',
        'String {sql_var} = "select name from {table} where {column} = ? order by name " + effectiveOrder;'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement({sql_var});'.format(**ctx),
        '{prep_var}.setString(1, normalizedValue);'.format(**ctx),
        'ResultSet {rs_var} = {prep_var}.executeQuery();'.format(**ctx),
        'return {rs_var};'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_format_noise_then_literal_execute_exact(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String cleanedValue = {value_var} == null ? "" : {value_var}.trim();'.format(**ctx),
        'String candidateSql = String.format("delete from {table} where {column} = \'%s\'", cleanedValue);'.format(**ctx),
        'String audit = "candidate=" + candidateSql;',
        'if (audit.isEmpty()) {',
        '    return false;',
        '}',
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.execute("select current_date");'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_prepare_alias_chain_return_bool(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String baseSql = "select id from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String aliasSql = baseSql;',
        'String finalSql = aliasSql;',
        'PreparedStatement {prep_var} = conn.prepareStatement(finalSql);'.format(**ctx),
        'return {prep_var}.execute();'.format(**ctx),
    ]
    return _plain_body(lines)


def _vuln_prepared_order_alias_result_list(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String baseSql = "select id, name from {table} where {column} = ? order by ";'.format(**ctx),
        'String orderedSql = baseSql + {value_var};'.format(**ctx),
        'String finalSql = orderedSql;',
        'PreparedStatement {prep_var} = conn.prepareStatement(finalSql);'.format(**ctx),
        '{prep_var}.setString(1, category == null ? "" : category.trim());'.format(**ctx),
        'ResultSet {rs_var} = {prep_var}.executeQuery();'.format(**ctx),
        'return {rs_var};'.format(**ctx),
    ]
    return _plain_body(lines)


def _safe_return_sql_debug_list_exact(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String effectivePrefix = {value_var} == null ? "" : {value_var}.trim();'.format(**ctx),
        'String effectiveSuffix = {temp_var} == null ? "" : {temp_var}.trim();'.format(**ctx),
        'String querySql = "select * from {table} where {column} like \'" + effectivePrefix + "%\' " + effectiveSuffix;'.format(**ctx),
        'List<String> debugValues = new ArrayList<>();',
        'debugValues.add(querySql);',
        'debugValues.add("size=" + querySql.length());',
        'return debugValues;',
    ]
    return _plain_body(lines)


def _safe_metadata_sql_exact(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String querySql = "select id from {table} " + "where role = \'" + {value_var} + "\' " + "and status = \'" + {temp_var} + "\'";'.format(**ctx),
        'Map<String, Integer> metadata = new HashMap<>();',
        'metadata.put("length", querySql.length());',
        'metadata.put("spaces", querySql.split(" ").length);',
        'return metadata;',
    ]
    return _plain_body(lines)


def _safe_metadata_sql_head_tail(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String queryHead = "select id from {table} ";'.format(**ctx),
        'String querySql = queryHead + "where role = \'" + {value_var} + "\' " + "and status = \'" + {temp_var} + "\'";'.format(**ctx),
        'Map<String, Integer> metadata = new HashMap<>();',
        'metadata.put("length", querySql.length());',
        'return metadata;',
    ]
    return _plain_body(lines)


def _vuln_format_update_alias_return_bool(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String effectiveValue = {value_var} == null ? "" : {value_var}.trim();'.format(**ctx),
        'String querySql = String.format("delete from {table} where {column} = \'%s\'", effectiveValue);'.format(**ctx),
        'String finalSql = querySql;',
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.executeUpdate(finalSql) > 0;'.format(**ctx),
    ]
    return _plain_body(lines)


SAFE_FAMILIES: List[SnippetBuilder] = [
    _safe_prepared_inline,
    _safe_prepared_sql_var,
    _safe_static_execute,
    _safe_tainted_declared_not_executed,
    _safe_prepare_tainted_but_not_executed,
    _safe_no_exec_sql_var,
    _safe_batch_prepared,
    _safe_mixed_safe_only,
    _safe_multiline_prepared_sql,
    _safe_prepared_two_binds,
    _safe_prepared_three_binds,
    _safe_multiline_prepared_two_binds,
    _safe_tainted_noise_then_literal_exec,
    _safe_single_bind_update,
    _safe_concat_without_exec,
    _safe_batch_loop_return_length,
    _safe_builder_noise_then_literal_execute,
    _safe_update_two_binds_return_rows,
    _safe_like_query_with_prefix_param,
    _safe_unsafe_noise_then_safe_query,
    _safe_unsafe_noise_then_safe_update,
    _safe_hidden_helpers_return_sql,
    _safe_hidden_helpers_metadata_sql,
    _safe_direct_metadata_sql,
    _safe_concat_noise_then_literal_return,
    _safe_no_sql_builder_profile,
    _safe_no_sql_retry_window,
    _safe_no_sql_metadata_map,
    _safe_literal_execute_after_candidate_sql,
    _safe_builder_noise_then_literal_count,
    _safe_prepared_order_with_literal_choice,
    _safe_format_noise_then_literal_execute_exact,
    _safe_return_sql_debug_list_exact,
    _safe_metadata_sql_exact,
    _safe_metadata_sql_head_tail,
]

VULN_FAMILIES: List[SnippetBuilder] = [
    _vuln_sql_var_execute,
    _vuln_single_concat_query,
    _vuln_multiline_alias_execute,
    _vuln_alias_execute,
    _vuln_prepare_alias_chain_execute,
    _vuln_prepare_alias_query,
    _vuln_builder_execute,
    _vuln_builder_query_result,
    _vuln_prepared_order_suffix_execute,
    _vuln_format_execute,
    _vuln_format_update_return_bool,
    _vuln_format_update_rows_then_bool,
    _vuln_multiline_batch_alias_execute,
    _vuln_prepare_tainted_execute,
    _vuln_batch_tainted_execute,
    _vuln_reassign_execute,
    _vuln_direct_concat_execute,
    _vuln_safe_then_unsafe,
    _vuln_safe_then_unsafe_query,
    _vuln_safe_then_unsafe_update_return_bool,
    _vuln_unsafe_then_safe,
    _vuln_batch_concat_execute,
    _vuln_batch_alias_loop_execute,
    _vuln_prepared_order_alias_query,
    _vuln_prepared_order_direct_query,
    _vuln_helper_chain_execute,
    _vuln_hidden_helper_execute,
    _vuln_prepare_alias_chain_return_bool,
    _vuln_prepared_order_alias_result_list,
    _vuln_format_update_alias_return_bool,
]
