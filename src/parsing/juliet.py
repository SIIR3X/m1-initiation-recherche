"""
Juliet Test Suite specific parsing.

Handles label assignment and per-file extraction based on
Juliet's naming conventions for vulnerable/safe methods.
"""

import os
from typing import List, Dict, Any, Optional

from src.parsing.java import extract_functions, clean, has_sql


# Juliet naming convention: method name prefix -> vulnerability label
# 1 = vulnerable, 0 = safe
JULIET_LABELS: Dict[str, int] = {
    'bad': 1,
    'badsink': 1,
    'badsource': 1,
    'goodg2b': 1,
    'goodb2g': 0,
}


def get_label(func_name: str) -> Optional[int]:
    """Return the vulnerability label for a Juliet function name, or None if unknown."""
    return JULIET_LABELS.get(func_name.lower())


def process_file(filepath: str) -> List[Dict[str, Any]]:
    """Extract labeled SQL snippets from a single Juliet Java file."""
    with open(filepath, encoding='utf-8', errors='ignore') as f:
        source = f.read()

    entries = []
    for func in extract_functions(source):
        label = get_label(func['name'])
        if label is None or not has_sql(func['body']):
            continue
        entries.append({
            'code_snippet': clean(func['body']),
            'is_vulnerable': label,
        })
    return entries


def collect_entries(input_dir: str) -> List[Dict[str, Any]]:
    """Walk a directory recursively and extract labeled entries from all .java files."""
    entries = []
    for root, _, files in os.walk(input_dir):
        for filename in files:
            if not filename.endswith('.java'):
                continue
            filepath = os.path.join(root, filename)
            try:
                entries.extend(process_file(filepath))
            except OSError:
                pass
    return entries
