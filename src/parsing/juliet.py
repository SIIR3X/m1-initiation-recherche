"""
Juliet dataset extraction aligned with the local structural objective.

Juliet method names (`bad`, `goodG2B`, `goodB2G`, ...) describe scenario-level
labels, but many methods are only wrappers or sources and do not contain the
final SQL sink themselves. For this project we want labels that match the local
method body the model actually sees.

Each extracted method is therefore relabeled from its own SQL flow:
  vulnerable <=> the method itself executes tainted SQL
  safe       <=> it does not
"""

from __future__ import annotations

import os
from typing import Any, Dict, List

from src.parsing.java import clean, extract_functions
from src.preprocessing.code import is_structurally_vulnerable, preprocess


def process_file(filepath: str) -> List[Dict[str, Any]]:
    """Extract structurally labeled SQL snippets from a single Juliet Java file."""
    with open(filepath, encoding='utf-8', errors='ignore') as f:
        source = f.read()

    entries: List[Dict[str, Any]] = []
    for func in extract_functions(source):
        body = clean(func['body'])
        if not preprocess(body):
            continue
        entries.append({
            'code_snippet': body,
            'is_vulnerable': int(is_structurally_vulnerable(body)),
        })
    return entries


def collect_entries(input_dir: str) -> List[Dict[str, Any]]:
    """Walk a directory recursively and extract labeled entries from all .java files."""
    entries: List[Dict[str, Any]] = []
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
