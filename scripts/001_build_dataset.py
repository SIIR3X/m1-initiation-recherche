"""
Construit le dataset depuis les fichiers Juliet et l'augmente avec des
snippets synthétiques variés.

Usage: python build_dataset.py <input_dir> <output_csv> [--verbose] [--augment N]

  --augment N : nombre de fois que chaque template est répété avec des
                variations aléatoires (défaut: 0 = pas d'augmentation)
"""

import csv
import os
import re
import sys
import random
from typing import List, Dict, Any, Optional


# ---------------------------------------------------------------------------
# Juliet
# ---------------------------------------------------------------------------

JULIET_LABELS = {
    'bad':       1,
    'badsink':   1,
    'badsource': 1,
    'goodg2b':   1,
    'goodb2g':   0,
}


def get_label(func_name: str) -> Optional[int]:
    return JULIET_LABELS.get(func_name.lower(), None)


def extract_functions(source: str) -> List[Dict[str, str]]:
    functions = []
    pattern = re.compile(
        r'(?:public|private|protected)(?:\s+static)?(?:\s+final)?\s+'
        r'[\w<>\[\]]+\s+(\w+)\s*\([^)]*\)\s*(?:throws\s+[\w,\s]+)?\s*\{',
        re.MULTILINE
    )
    for match in pattern.finditer(source):
        start = match.end() - 1
        depth, i = 0, start
        while i < len(source):
            if source[i] == '{':
                depth += 1
            elif source[i] == '}':
                depth -= 1
                if depth == 0:
                    functions.append({'name': match.group(1), 'body': source[start:i + 1]})
                    break
            i += 1
    return functions


def clean(body: str) -> str:
    body = re.sub(r'//[^\n]*', '', body)
    body = re.sub(r'/\*.*?\*/', '', body, flags=re.DOTALL)
    body = re.sub(r'^\s*\{', '', body)
    body = re.sub(r'\}\s*$', '', body)
    return ' '.join(body.split())


SQL_KEYWORDS = re.compile(
    r'\b(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|EXEC|UNION|FROM|WHERE)\b',
    re.IGNORECASE
)

SQL_EXECUTE = re.compile(
    r'\.execute(Query|Update|Batch)?\s*\(',
    re.IGNORECASE
)


def process_file(filepath: str) -> List[Dict[str, Any]]:
    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()
    entries = []
    for func in extract_functions(content):
        label = get_label(func['name'])
        if label is None:
            continue
        if not SQL_KEYWORDS.search(func['body']):
            continue
        if not SQL_EXECUTE.search(func['body']):
            continue
        entries.append({
            'code_snippet': clean(func['body']),
            'is_vulnerable': label
        })
    return entries


# ---------------------------------------------------------------------------
# Augmentation
# ---------------------------------------------------------------------------

# Variables de substitution
COLUMNS  = ['id', 'name', 'email', 'username', 'token', 'role', 'phone', 'address', 'code', 'ref']
VARS     = ['data', 'userInput', 'param', 'value', 'input', 'userId', 'request', 'query', 'str', 'raw']
TABLES   = ['users', 'accounts', 'products', 'orders', 'sessions', 'logs', 'records', 'items']
SET_TYPES = ['String', 'String', 'String', 'Int', 'String', 'Long', 'String', 'String']

# Templates sûrs
SAFE_TEMPLATES = [
    # 1 paramètre SELECT
    ('Connection dbConnection = null; PreparedStatement sqlStatement = null; ResultSet resultSet = null; '
     'dbConnection = IO.getDBConnection(); '
     'sqlStatement = dbConnection.prepareStatement("SELECT * FROM {table} WHERE {col}=?"); '
     'sqlStatement.set{stype}(1, {var}); '
     'resultSet = sqlStatement.executeQuery();'),

    # 1 paramètre INSERT
    ('Connection dbConnection = null; PreparedStatement sqlStatement = null; '
     'dbConnection = IO.getDBConnection(); '
     'sqlStatement = dbConnection.prepareStatement("INSERT INTO {table} ({col}) VALUES (?)"); '
     'sqlStatement.set{stype}(1, {var}); '
     'sqlStatement.executeUpdate();'),

    # 1 paramètre UPDATE
    ('Connection dbConnection = null; PreparedStatement sqlStatement = null; '
     'dbConnection = IO.getDBConnection(); '
     'sqlStatement = dbConnection.prepareStatement("UPDATE {table} SET active=1 WHERE {col}=?"); '
     'sqlStatement.set{stype}(1, {var}); '
     'sqlStatement.executeUpdate();'),

    # 1 paramètre DELETE
    ('Connection dbConnection = null; PreparedStatement sqlStatement = null; '
     'dbConnection = IO.getDBConnection(); '
     'sqlStatement = dbConnection.prepareStatement("DELETE FROM {table} WHERE {col}=?"); '
     'sqlStatement.set{stype}(1, {var}); '
     'sqlStatement.executeUpdate();'),

    # 3 paramètres SELECT
    ('Connection dbConnection = null; PreparedStatement sqlStatement = null; ResultSet resultSet = null; '
     'dbConnection = IO.getDBConnection(); '
     'sqlStatement = dbConnection.prepareStatement("SELECT * FROM {table} WHERE name=? AND role=? AND active=?"); '
     'sqlStatement.setString(1, {var}); '
     'sqlStatement.setString(2, role); '
     'sqlStatement.setInt(3, 1); '
     'resultSet = sqlStatement.executeQuery();'),
]

# Templates vulnérables
VULN_TEMPLATES = [
    # Variable intermédiaire SELECT
    ('Connection dbConnection = null; Statement sqlStatement = null; ResultSet resultSet = null; '
     'dbConnection = IO.getDBConnection(); '
     'String queryString = "SELECT * FROM {table} WHERE {col}=\'" + {var} + "\'"; '
     'sqlStatement = dbConnection.createStatement(); '
     'resultSet = sqlStatement.executeQuery(queryString);'),

    # Variable intermédiaire INSERT
    ('Connection dbConnection = null; Statement sqlStatement = null; '
     'dbConnection = IO.getDBConnection(); '
     'String queryString = "INSERT INTO {table} ({col}) VALUES (\'" + {var} + "\')"; '
     'sqlStatement = dbConnection.createStatement(); '
     'sqlStatement.executeUpdate(queryString);'),

    # Variable intermédiaire UPDATE
    ('Connection dbConnection = null; Statement sqlStatement = null; '
     'dbConnection = IO.getDBConnection(); '
     'String queryString = "UPDATE {table} SET {col}=\'" + {var} + "\' WHERE id=1"; '
     'sqlStatement = dbConnection.createStatement(); '
     'sqlStatement.executeUpdate(queryString);'),

    # StringBuilder
    ('Connection dbConnection = null; Statement sqlStatement = null; ResultSet resultSet = null; '
     'dbConnection = IO.getDBConnection(); '
     'StringBuilder sb = new StringBuilder("SELECT * FROM {table} WHERE {col}=\'"); '
     'sb.append({var}); sb.append("\'"); '
     'sqlStatement = dbConnection.createStatement(); '
     'resultSet = sqlStatement.executeQuery(sb.toString());'),

    # String.format
    ('Connection dbConnection = null; Statement sqlStatement = null; ResultSet resultSet = null; '
     'dbConnection = IO.getDBConnection(); '
     'String queryString = String.format("SELECT * FROM {table} WHERE {col}=\'%s\'", {var}); '
     'sqlStatement = dbConnection.createStatement(); '
     'resultSet = sqlStatement.executeQuery(queryString);'),
]


def generate_augmented(n: int) -> List[Dict[str, Any]]:
    """Génère n variations de chaque template."""
    rows = []
    random.seed(42)

    for _ in range(n):
        col   = random.choice(COLUMNS)
        var   = random.choice(VARS)
        table = random.choice(TABLES)
        stype = random.choice(SET_TYPES)

        for template in SAFE_TEMPLATES:
            snippet = template.format(col=col, var=var, table=table, stype=stype)
            rows.append({'code_snippet': snippet, 'is_vulnerable': 0})

        for template in VULN_TEMPLATES:
            snippet = template.format(col=col, var=var, table=table)
            rows.append({'code_snippet': snippet, 'is_vulnerable': 1})

    # Dédoublonnage
    seen = set()
    unique = []
    for row in rows:
        key = row['code_snippet']
        if key not in seen:
            seen.add(key)
            unique.append(row)

    return unique


# ---------------------------------------------------------------------------
# Pipeline principal
# ---------------------------------------------------------------------------

def build_dataset(input_dir: str, output_csv: str, verbose: bool = False, augment: int = 0) -> None:
    java_files = [
        os.path.join(root, f)
        for root, _, files in os.walk(input_dir)
        for f in files if f.endswith('.java')
    ]

    if not java_files:
        print(f"Aucun fichier .java trouve dans : {input_dir}")
        sys.exit(1)

    all_entries, processed, skipped = [], 0, 0

    for i, filepath in enumerate(java_files, 1):
        if verbose:
            print(f"[{i}/{len(java_files)}] {os.path.basename(filepath)}", end=' ')
        try:
            entries = process_file(filepath)
            all_entries.extend(entries)
            processed += 1
            if verbose:
                print(f"-> {len(entries)} entree(s)")
        except Exception as e:
            skipped += 1
            if verbose:
                print(f"ERREUR: {e}")

    unique = list({(e['code_snippet'], e['is_vulnerable']): e for e in all_entries}.values())

    print(f"\nFichiers  : {processed} traites, {skipped} ignores")
    print(f"Juliet    : {len(unique)} entrees")

    # Augmentation
    if augment > 0:
        augmented = generate_augmented(augment)
        n_safe = sum(1 for e in augmented if e['is_vulnerable'] == 0)
        n_vuln = sum(1 for e in augmented if e['is_vulnerable'] == 1)
        print(f"Augmente  : {len(augmented)} entrees ({n_vuln} vuln, {n_safe} sures) — {augment} iterations")
        unique = list({(e['code_snippet'], e['is_vulnerable']): e
                       for e in unique + augmented}.values())

    vulnerable = sum(1 for e in unique if e['is_vulnerable'] == 1)
    print(f"Total     : {len(unique)} ({vulnerable} vulnerables, {len(unique) - vulnerable} sures)")

    if os.path.dirname(output_csv):
        os.makedirs(os.path.dirname(output_csv), exist_ok=True)

    with open(output_csv, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['code_snippet', 'is_vulnerable'])
        writer.writeheader()
        writer.writerows(unique)

    print(f"Output    : {output_csv}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python build_dataset.py <input_dir> <output_csv> [--verbose] [--augment N]")
        sys.exit(1)

    augment = 0
    for i, arg in enumerate(sys.argv):
        if arg == '--augment' and i + 1 < len(sys.argv):
            augment = int(sys.argv[i + 1])

    build_dataset(
        sys.argv[1],
        sys.argv[2],
        verbose='--verbose' in sys.argv,
        augment=augment
    )