"""Run the shipped detection model on models/detection/input.java."""

from __future__ import annotations

import argparse
import os
import re
import sys
import textwrap
from pathlib import Path
from typing import Dict, List

os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL', '3')

import tensorflow as tf


MODEL_DIR = Path(__file__).resolve().parent
ROOT_DIR = MODEL_DIR.parent.parent
sys.path.insert(0, os.fspath(ROOT_DIR))

from src.dataset.tokenizer import encode, load_tokenizer
from src.preprocessing.code import preprocess


_METHOD_PATTERN = re.compile(
    r'(?:public|private|protected)(?:\s+static)?(?:\s+final)?\s+'
    r'[\w.<>?\[\]]+\s+(\w+)\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\s*\{',
    re.MULTILINE,
)


def parse_args() -> argparse.Namespace:
    """Parse command line arguments."""
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', default=os.fspath(MODEL_DIR / 'input.java'))
    parser.add_argument('--output', default=os.fspath(MODEL_DIR / 'output.java'))
    parser.add_argument('--model', default=os.fspath(MODEL_DIR / 'model.keras'))
    parser.add_argument('--tokenizer', default=os.fspath(MODEL_DIR / 'tokenizer.pkl'))
    parser.add_argument('--stats', default=os.fspath(MODEL_DIR / 'stats.txt'))
    return parser.parse_args()


def extract_functions_with_source(source: str) -> List[Dict[str, str]]:
    """Extract method name, body, and full source."""
    functions: List[Dict[str, str]] = []

    for match in _METHOD_PATTERN.finditer(source):
        body_start = match.end() - 1
        depth = 0
        index = body_start

        while index < len(source):
            if source[index] == '{':
                depth += 1
            elif source[index] == '}':
                depth -= 1
                if depth == 0:
                    functions.append({
                        'name': match.group(1),
                        'body': source[body_start:index + 1],
                        'source': source[match.start():index + 1],
                    })
                    break
            index += 1

    return functions


def load_maxlen(stats_path: str) -> int:
    """Read maxlen from stats.txt."""
    with open(stats_path, encoding='utf-8') as file_obj:
        stats = dict(line.strip().split('=') for line in file_obj if '=' in line)
    return int(stats['maxlen'])


def render_output(vulnerable_rows: List[Dict[str, object]]) -> str:
    """Build the Java output file content."""
    lines = ['public class Model1Output {', '']

    if not vulnerable_rows:
        lines.append('    // No vulnerable methods predicted.')
        lines.append('}')
        return '\n'.join(lines) + '\n'

    for row in vulnerable_rows:
        lines.extend([
            '    /*',
            f"    Function: {row['name']}",
            f"    Vulnerable: {row['vuln_pct']:.1f}%",
            f"    Safe: {row['safe_pct']:.1f}%",
            '    Verdict: VULNERABLE',
            '    */',
            textwrap.indent(str(row['source']).strip(), '    '),
            '',
        ])

    lines.append('}')
    return '\n'.join(lines) + '\n'


def main() -> None:
    """Run prediction and export vulnerable methods."""
    args = parse_args()

    with open(args.input, encoding='utf-8') as file_obj:
        source = file_obj.read()

    functions = extract_functions_with_source(source)
    if not functions:
        with open(args.output, 'w', encoding='utf-8') as file_obj:
            file_obj.write(render_output([]))
        print('No functions found.')
        return

    rows = []
    for function in functions:
        processed = preprocess(function['body'])
        if not processed:
            continue
        rows.append((function, processed))

    if not rows:
        with open(args.output, 'w', encoding='utf-8') as file_obj:
            file_obj.write(render_output([]))
        print('No functions found.')
        return

    tokenizer = load_tokenizer(args.tokenizer)
    maxlen = load_maxlen(args.stats)
    model = tf.keras.models.load_model(args.model)

    texts = [processed for _, processed in rows]
    X_seq = encode(tokenizer, texts, maxlen)
    scores = model.predict(X_seq, verbose=0).flatten()

    col_name = max(max(len(function['name']) for function, _ in rows), len('Function'))
    header = (
        f"{'Function':<{col_name}}  "
        f"{'Vulnerable %':>13}  "
        f"{'Safe %':>8}  "
        f"{'Verdict':<11}"
    )
    print()
    print(header)
    print('-' * len(header))

    vulnerable_rows: List[Dict[str, object]] = []
    for (function, _), score in zip(rows, scores):
        verdict = 'VULNERABLE' if score >= 0.5 else 'SAFE'
        vuln_pct = float(score * 100)
        safe_pct = float((1 - score) * 100)
        print(f"{function['name']:<{col_name}}  {vuln_pct:>12.1f}%  {safe_pct:>7.1f}%  {verdict:<11}")

        if verdict == 'VULNERABLE':
            vulnerable_rows.append({
                'name': function['name'],
                'vuln_pct': vuln_pct,
                'safe_pct': safe_pct,
                'source': function['source'],
            })

    with open(args.output, 'w', encoding='utf-8') as file_obj:
        file_obj.write(render_output(vulnerable_rows))

    print()
    print(f'Output written to: {args.output}')


if __name__ == '__main__':
    main()
