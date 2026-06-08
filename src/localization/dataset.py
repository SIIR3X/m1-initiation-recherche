"""Build function level records for model 2."""

from __future__ import annotations

import json
import os
import random
import textwrap
from typing import Any, Dict, List

from src.dataset.augmentation_builders import Context, SnippetBuilder, VULN_FAMILIES, build_context
from src.localization.labels import vulnerable_function_lines
from src.parsing.java import extract_functions
from src.preprocessing.code import is_structurally_vulnerable, preprocess


def _record_from_function(function: Dict[str, Any], origin: str) -> Dict[str, Any] | None:
    if not preprocess(function['body']):
        return None

    if not is_structurally_vulnerable(function['body']):
        return None

    vulnerable_lines = vulnerable_function_lines(function)
    if not vulnerable_lines:
        return None

    return {
        'function_name': function['name'],
        'function_source': function['source'],
        'vulnerable_lines': json.dumps(vulnerable_lines),
        'n_vulnerable_lines': len(vulnerable_lines),
        'origin': origin,
    }


def deduplicate(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Deduplicate function records."""
    seen = set()
    unique: List[Dict[str, Any]] = []

    for record in records:
        key = (record['function_source'], record['vulnerable_lines'])
        if key in seen:
            continue
        seen.add(key)
        unique.append(record)

    return unique


def collect_vulnerable_records(input_dir: str) -> List[Dict[str, Any]]:
    """Collect vulnerable function records from Juliet."""
    records: List[Dict[str, Any]] = []

    for root, _, files in os.walk(input_dir):
        for filename in files:
            if not filename.endswith('.java'):
                continue
            filepath = os.path.join(root, filename)
            try:
                with open(filepath, encoding='utf-8', errors='ignore') as file_obj:
                    source = file_obj.read()
            except OSError:
                continue

            for function in extract_functions(source):
                record = _record_from_function(function, origin='juliet')
                if record is not None:
                    records.append(record)

    return deduplicate(records)


def _wrap_synthetic_method(snippet: str, index: int) -> str:
    body = textwrap.indent(snippet.strip(), '        ')
    return (
        f'public class SyntheticLocalization{index} {{\n'
        f'    public boolean syntheticCase{index}(Connection conn, String input) throws SQLException {{\n'
        f'{body}\n'
        f'    }}\n'
        f'}}\n'
    )


def _loc_safe_then_unsafe_mixed(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String safeSql = "select id from {table} where {column} = ?";'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement(safeSql);'.format(**ctx),
        '{prep_var}.setString(1, {value_var} == null ? "" : {value_var}.trim());'.format(**ctx),
        'ResultSet {rs_var} = {prep_var}.executeQuery();'.format(**ctx),
        'if ({rs_var}.next()) {{'.format(**ctx),
        '    touch("safe-hit");',
        '}',
        'String querySql = "delete from {table} where {column} = \'" + {temp_var} + "\'";'.format(**ctx),
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.executeUpdate(querySql) > 0;'.format(**ctx),
    ]
    return '\n'.join(lines)


def _loc_conditional_alias_execute(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String safeSql = "select 1";',
        'String dangerousSql = "delete from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String chosenSql = dangerousSql == null ? safeSql : dangerousSql;',
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.execute(chosenSql);'.format(**ctx),
    ]
    return '\n'.join(lines)


def _loc_prepared_alias_query(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String baseSql = "select * from {table} where {column} = ? order by ";'.format(**ctx),
        'String orderedSql = baseSql + {value_var};'.format(**ctx),
        'String finalSql = orderedSql;',
        'PreparedStatement {prep_var} = conn.prepareStatement(finalSql);'.format(**ctx),
        '{prep_var}.setString(1, {temp_var} == null ? "" : {temp_var}.trim());'.format(**ctx),
        'ResultSet {rs_var} = {prep_var}.executeQuery();'.format(**ctx),
        'return {rs_var}.next();'.format(**ctx),
    ]
    return '\n'.join(lines)


def _loc_multiline_concat_query(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String querySql =',
        '    "select * " +',
        '    "from {table} " +'.format(**ctx),
        '    "where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'ResultSet {rs_var} = {stmt_var}.executeQuery(querySql);'.format(**ctx),
        'return {rs_var}.next();'.format(**ctx),
    ]
    return '\n'.join(lines)


def _loc_builder_query(rng: random.Random, ctx: Context) -> str:
    lines = [
        'StringBuilder builder = new StringBuilder("select * from {table} where {column} = \'");'.format(**ctx),
        'builder.append({value_var} == null ? "" : {value_var}.trim());'.format(**ctx),
        'builder.append("\' order by id");',
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'ResultSet {rs_var} = {stmt_var}.executeQuery(builder.toString());'.format(**ctx),
        'return {rs_var}.next();'.format(**ctx),
    ]
    return '\n'.join(lines)


def _loc_builder_delete(rng: random.Random, ctx: Context) -> str:
    lines = [
        'StringBuilder builder = new StringBuilder("delete from {table} where {column} = \'");'.format(**ctx),
        'builder.append({value_var});'.format(**ctx),
        'builder.append("\'");',
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.executeUpdate(builder.toString()) > 0;'.format(**ctx),
    ]
    return '\n'.join(lines)


def _loc_fragment_then_sql_execute(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String firstPart = "{column} = \'" + {value_var} + "\'";'.format(**ctx),
        'String secondPart = firstPart + " and owner = \'" + {temp_var} + "\'";'.format(**ctx),
        'String querySql = "update {table} set archived = 1 where " + secondPart;'.format(**ctx),
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.execute(querySql);'.format(**ctx),
    ]
    return '\n'.join(lines)


def _loc_adjacent_safe_and_unsafe_query(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String safeSql = "select * from {table} where id = ?";'.format(**ctx),
        'String unsafeSql = "select * from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement(safeSql);'.format(**ctx),
        '{prep_var}.setInt(1, recordId);',
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'ResultSet {rs_var} = {stmt_var}.executeQuery(unsafeSql);'.format(**ctx),
        'return {rs_var}.next();'.format(**ctx),
    ]
    return '\n'.join(lines)


def _loc_adjacent_safe_and_unsafe_update(rng: random.Random, ctx: Context) -> str:
    lines = [
        'String safeSql = "delete from {table} where id = ?";'.format(**ctx),
        'String unsafeSql = "delete from {table} where {column} = \'" + {value_var} + "\'";'.format(**ctx),
        'PreparedStatement {prep_var} = conn.prepareStatement(safeSql);'.format(**ctx),
        '{prep_var}.setInt(1, recordId);',
        'Statement {stmt_var} = conn.createStatement();'.format(**ctx),
        'return {stmt_var}.executeUpdate(unsafeSql) > 0;'.format(**ctx),
    ]
    return '\n'.join(lines)


TARGETED_VULN_FAMILIES: List[SnippetBuilder] = [
    _loc_safe_then_unsafe_mixed,
    _loc_conditional_alias_execute,
    _loc_prepared_alias_query,
    _loc_multiline_concat_query,
    _loc_builder_query,
    _loc_builder_delete,
    _loc_fragment_then_sql_execute,
    _loc_adjacent_safe_and_unsafe_query,
    _loc_adjacent_safe_and_unsafe_update,
]


def generate_vulnerable_records(count: int, seed: int = 42) -> List[Dict[str, Any]]:
    """Generate vulnerable synthetic records."""
    rng = random.Random(seed)
    records: List[Dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    attempts = 0
    builders = list(VULN_FAMILIES) + TARGETED_VULN_FAMILIES * 6
    max_attempts = max(800, count * 120)

    while len(records) < count and attempts < max_attempts:
        family = builders[attempts % len(builders)]
        context = build_context(rng, attempts)
        snippet = family(rng, context)
        source = _wrap_synthetic_method(snippet, attempts)
        function = extract_functions(source)[0]
        record = _record_from_function(function, origin='synthetic')
        attempts += 1

        if record is None:
            continue

        key = (record['function_source'], record['vulnerable_lines'])
        if key in seen:
            continue

        seen.add(key)
        records.append(record)

    if len(records) < count:
        raise RuntimeError(f'Unable to generate enough vulnerable records ({len(records)}/{count}).')

    return records
