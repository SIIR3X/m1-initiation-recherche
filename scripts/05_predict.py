"""
Predict SQL injection vulnerabilities in a Java source file.

Arguments:
    java_file        Path to the Java file to analyze
    --model          Path to the trained model (default: data/processed/model_best.keras)
    --tokenizer      Path to the tokenizer (default: data/processed/tokenizer.pkl)
    --stats          Path to stats.txt (default: data/processed/stats.txt)
"""

import argparse
import os
import sys

import numpy as np
import tensorflow as tf

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.dataset.tokenizer import encode, load_tokenizer
from src.parsing.java import extract_functions, has_sql
from src.preprocessing.code import preprocess


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument('java_file', help='Path to the Java file to analyze')
    parser.add_argument('--model', default='data/processed/model_best.keras')
    parser.add_argument('--tokenizer', default='data/processed/tokenizer.pkl')
    parser.add_argument('--stats', default='data/processed/stats.txt')
    parser.add_argument('--include_sql_without_sink', action='store_true',
                        help='Include methods that contain SQL text even without an execute* sink')
    return parser.parse_args()


def has_sql_text(body: str) -> bool:
    sql_keywords = ('select', 'insert', 'update', 'delete', 'create', 'drop', 'alter', 'from', 'where')
    body_lower = body.lower()
    return any(keyword in body_lower for keyword in sql_keywords)


def main() -> None:
    args = parse_args()

    with open(args.java_file, encoding='utf-8') as f:
        source = f.read()

    if args.include_sql_without_sink:
        functions = [fn for fn in extract_functions(source) if has_sql_text(fn['body'])]
    else:
        functions = [fn for fn in extract_functions(source) if has_sql(fn['body'])]

    if not functions:
        print("No SQL-related functions found.")
        return

    with open(args.stats) as f:
        stats = dict(line.strip().split('=') for line in f)
    maxlen = int(stats['maxlen'])

    tokenizer = load_tokenizer(args.tokenizer)
    model = tf.keras.models.load_model(args.model)

    pairs = [(fn, preprocess(fn['body'])) for fn in functions]
    pairs = [(fn, text) for fn, text in pairs if text]
    if not pairs:
        print("No SQL-related functions found.")
        return

    functions = [fn for fn, _ in pairs]
    texts = [text for _, text in pairs]
    X_seq = encode(tokenizer, texts, maxlen)
    scores = model.predict(X_seq, verbose=0).flatten()

    col_fn = max(len(fn['name']) for fn in functions)
    col_fn = max(col_fn, len("Function"))
    has_labels = any('label' in fn for fn in functions)

    if has_labels:
        header = f"{'Function':<{col_fn}}  {'Vulnerable %':>13}  {'Safe %':>8}  {'Prediction':<12}  {'Ground Truth':<14}  Status"
    else:
        header = f"{'Function':<{col_fn}}  {'Vulnerable %':>13}  {'Safe %':>8}  Prediction"
    print(f"\n{header}")
    print('-' * len(header))

    correct = total_labeled = 0
    for fn, score in zip(functions, scores):
        prediction = 'VULNERABLE' if score >= 0.5 else 'SAFE'
        vuln_pct = score * 100
        safe_pct = (1 - score) * 100

        if has_labels:
            label = fn.get('label')
            if label is not None:
                ground_truth = 'VULNERABLE' if label else 'SAFE'
                status = 'OK' if prediction == ground_truth else 'WRONG'
                total_labeled += 1
                correct += (prediction == ground_truth)
            else:
                ground_truth = '?'
                status = '?'
            print(f"{fn['name']:<{col_fn}}  {vuln_pct:>12.1f}%  {safe_pct:>7.1f}%  {prediction:<12}  {ground_truth:<14}  {status}")
        else:
            flag = ' <--' if prediction == 'VULNERABLE' else ''
            print(f"{fn['name']:<{col_fn}}  {vuln_pct:>12.1f}%  {safe_pct:>7.1f}%  {prediction}{flag}")

    print()
    if has_labels and total_labeled > 0:
        print(f"Accuracy on labeled functions: {correct}/{total_labeled} ({100 * correct / total_labeled:.1f}%)")
        print()


if __name__ == '__main__':
    main()
