"""
Extrait toutes les fonctions d'un fichier Java et les prépare
comme données d'entrée pour le modèle (même nettoyage que build_dataset.py).

Usage: python extract_snippets.py <fichier.java> <output_csv>
"""

import csv
import os
import re
import sys
from typing import List, Dict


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


def extract_snippets(filepath: str, output_csv: str) -> None:
    if not os.path.exists(filepath):
        print(f"ERREUR: {filepath} n'existe pas")
        sys.exit(1)

    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()

    snippets = []
    for func in extract_functions(content):
        body = func['body']
        if not SQL_KEYWORDS.search(body):
            continue
        if not SQL_EXECUTE.search(body):
            continue
        snippets.append({
            'function_name': func['name'],
            'code_snippet': clean(body)
        })

    if not snippets:
        print("Aucune fonction avec SQL direct trouvée.")
        sys.exit(0)

    with open(output_csv, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['function_name', 'code_snippet'])
        writer.writeheader()
        writer.writerows(snippets)

    print(f"Fonctions extraites : {len(snippets)}")
    print(f"Output              : {output_csv}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: python extract_snippets.py <fichier.java> <output_csv>")
        sys.exit(1)

    extract_snippets(sys.argv[1], sys.argv[2])