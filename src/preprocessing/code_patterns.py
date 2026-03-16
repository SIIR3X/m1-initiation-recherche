"""Store regex patterns and token sets for preprocessing."""

from __future__ import annotations

import re


SQL_KEYWORDS = re.compile(
    r'\b(select|insert|update|delete|from|where|join|into|values|order|group|having|union|limit)\b',
    re.IGNORECASE,
)

COMMENT_LINE = re.compile(r'//[^\n]*')
COMMENT_BLOCK = re.compile(r'/\*.*?\*/', re.DOTALL)

STRING_LITERAL = re.compile(r'^"(?:\\.|[^"\\])*"$')
CHAR_LITERAL = re.compile(r"^'(?:\\.|[^'\\])'$")
NUMBER_LITERAL = re.compile(r'^\d+(?:\.\d+)?[a-zA-Z]*$')
SIMPLE_VAR = re.compile(r'^[A-Za-z_]\w*$')

STRING_DECL = re.compile(
    r'\bString\s+(\w+)\s*=\s*((?:[^;\n"]|"(?:\\.|[^"\\])*")*)\s*;',
    re.MULTILINE,
)

STRING_ASSIGN = re.compile(
    r'(?<![\w.])(\w+)\s*=\s*((?:[^;\n"]|"(?:\\.|[^"\\])*")*)\s*;',
    re.MULTILINE,
)

SB_DECL = re.compile(
    r'\bStringBuilder\s+(\w+)\s*=\s*new\s+StringBuilder\s*\(',
    re.MULTILINE,
)

SB_APPEND = re.compile(r'\b(\w+)\s*\.\s*append\s*\(', re.MULTILINE)

PREP_STMT_DECL = re.compile(
    r'\bPreparedStatement\s+(\w+)\s*=\s*\w+\s*\.\s*prepareStatement\s*\(',
    re.MULTILINE,
)

PREP_STMT_NULL_DECL = re.compile(
    r'\bPreparedStatement\s+(\w+)\s*(?:=\s*null\s*)?;',
    re.MULTILINE,
)

PREP_STMT_ASSIGN = re.compile(
    r'\b(\w+)\s*=\s*\w+\s*\.\s*prepareStatement\s*\(',
    re.MULTILINE,
)

SETTER = re.compile(
    r'\.\s*set(?:String|Int|Long|Double|Float|Boolean|Date|Object|Bytes?|Timestamp)\s*\(',
    re.IGNORECASE | re.MULTILINE,
)

EXEC_METHOD = re.compile(
    r'(\w+)\s*\.\s*(executeQuery|executeUpdate|execute|executeBatch|executeLargeUpdate)\s*\(',
    re.IGNORECASE | re.MULTILINE,
)

BATCH_METHOD = re.compile(r'(\w+)\s*\.\s*addBatch\s*\(', re.IGNORECASE | re.MULTILINE)

STRUCTURAL_TOKENS = frozenset({
    'SQL_STRING_SAFE',
    'SQL_STRING_TAINTED',
    'PREPARE_SAFE',
    'PREPARE_TAINTED',
    'BIND_PARAM',
    'BATCH_SAFE',
    'BATCH_TAINTED',
    'EXEC_SAFE',
    'EXEC_TAINTED',
    'EXEC_UNKNOWN',
    'NO_SQL_EXEC',
})

VULNERABLE_TOKENS = frozenset({'EXEC_TAINTED'})
