"""
Evaluate the model 2 line localization classifier.

Arguments:
    --x_test         Path to X_test_lines.npy
    --y_test         Path to y_test_lines.npy
    --model          Path to the best line model
    --manifest       Path to line_manifest.csv
    --output_report  Path to save the text report
"""

from __future__ import annotations

import argparse
import csv
import os
import sys
from collections import defaultdict

os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL', '3')
os.environ.setdefault('MPLCONFIGDIR', '/tmp/matplotlib')

import numpy as np
import tensorflow as tf
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Evaluate the localization classifier.')
    parser.add_argument('--x_test', default='data/processed/X_test_lines.npy')
    parser.add_argument('--y_test', default='data/processed/y_test_lines.npy')
    parser.add_argument('--model', default='data/processed/model_lines_best.keras')
    parser.add_argument('--manifest', default='data/processed/line_manifest.csv')
    parser.add_argument('--output_report', default='data/processed/evaluation_report_lines.txt')
    return parser.parse_args()


def _exact_match_rate(y_pred: np.ndarray, manifest_path: str) -> float:
    groups_actual = defaultdict(set)
    groups_pred = defaultdict(set)

    with open(manifest_path, newline='', encoding='utf-8') as file_obj:
        for row in csv.DictReader(file_obj):
            if row['split'] != 'test':
                continue
            key = (row['function_index'], row['function_name'])
            line_number = int(row['line_number'])
            index = int(row['index'])
            if int(row['is_target']) == 1:
                groups_actual[key].add(line_number)
            if int(y_pred[index]) == 1:
                groups_pred[key].add(line_number)

    keys = set(groups_actual) | set(groups_pred)
    if not keys:
        return 0.0

    exact_matches = sum(groups_actual.get(key, set()) == groups_pred.get(key, set()) for key in keys)
    return exact_matches / len(keys)


def main() -> None:
    args = parse_args()

    X_test = np.load(args.x_test)
    y_test = np.load(args.y_test)

    model = tf.keras.models.load_model(args.model)
    y_prob = model.predict(X_test, verbose=0).flatten()
    y_pred_local = (y_prob >= 0.5).astype(int)

    acc = accuracy_score(y_test, y_pred_local)
    precision = precision_score(y_test, y_pred_local, zero_division=0)
    recall = recall_score(y_test, y_pred_local, zero_division=0)
    f1 = f1_score(y_test, y_pred_local, zero_division=0)

    y_pred_full = np.zeros(_manifest_size(args.manifest), dtype=int)
    with open(args.manifest, newline='', encoding='utf-8') as file_obj:
        test_rows = [row for row in csv.DictReader(file_obj) if row['split'] == 'test']
    for row, pred in zip(test_rows, y_pred_local):
        y_pred_full[int(row['index'])] = int(pred)

    exact_match = _exact_match_rate(y_pred_full, args.manifest)

    report = (
        f'Line accuracy:   {acc:.4f}\n'
        f'Line precision:  {precision:.4f}\n'
        f'Line recall:     {recall:.4f}\n'
        f'Line F1-score:   {f1:.4f}\n'
        f'Function exact match: {exact_match:.4f}\n'
    )

    print(report)
    with open(args.output_report, 'w', encoding='utf-8') as file_obj:
        file_obj.write(report)
    print(f'Report saved: {args.output_report}')


def _manifest_size(path: str) -> int:
    """Return the number of rows in one manifest."""
    with open(path, newline='', encoding='utf-8') as file_obj:
        return sum(1 for _ in csv.DictReader(file_obj))


if __name__ == '__main__':
    main()
