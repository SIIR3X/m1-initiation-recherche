"""
Tokenize the model 2 localization dataset.

Arguments:
    dataset_csv    CSV produced by 11_build_localization_dataset.py
    --maxlen N     Sequence length after padding
    --radius N     Number of context lines on each side
    --seed N       Random seed for grouped split generation
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from src.dataset.splits import group_split, structural_group_id
from src.dataset.tokenizer import build_tokenizer, encode, save_tokenizer
from src.localization.labels import analyze_function_lines
from src.localization.preprocessing import (
    build_line_context_text,
    build_function_context_tokens,
    should_keep_line,
    tokenize_function_source_lines,
)
from src.parsing.java import extract_functions


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Tokenize the localization dataset.')
    parser.add_argument('dataset_csv', help='Input CSV produced by 11_build_localization_dataset.py')
    parser.add_argument('--maxlen', type=int, default=256, help='Padded sequence length')
    parser.add_argument('--radius', type=int, default=2, help='Context lines on each side')
    parser.add_argument('--seed', type=int, default=42, help='Random seed for grouped split generation')
    parser.add_argument('--train_size', type=float, default=0.7, help='Training split ratio')
    parser.add_argument('--val_size', type=float, default=0.1, help='Validation split ratio')
    parser.add_argument('--test_size', type=float, default=0.2, help='Test split ratio')
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    rows = []
    n_functions = 0
    with open(args.dataset_csv, newline='', encoding='utf-8') as file_obj:
        for function_index, record in enumerate(csv.DictReader(file_obj)):
            n_functions += 1
            function_name = record['function_name']
            function_source = record['function_source']
            vulnerable_lines = set(json.loads(record['vulnerable_lines']))
            origin = record.get('origin', 'unknown')
            function = extract_functions(function_source)[0]
            analysis = analyze_function_lines(function)
            line_tokens = tokenize_function_source_lines(function_source)
            function_tokens = build_function_context_tokens(function['body'])
            source_lines = function_source.splitlines()
            function_group = structural_group_id(function_source)

            for line_number, source_line in enumerate(source_lines, 1):
                tokens = line_tokens[line_number - 1] if line_number - 1 < len(line_tokens) else []
                if not should_keep_line(source_line, tokens):
                    continue

                rows.append({
                    'function_index': function_index,
                    'function_name': function_name,
                    'group_id': function_group,
                    'line_number': line_number,
                    'is_target': int(line_number in vulnerable_lines),
                    'origin': origin,
                    'context_text': build_line_context_text(
                        line_tokens,
                        line_number,
                        radius=args.radius,
                        function_tokens=function_tokens,
                        line_tags=analysis.line_tags,
                    ),
                })

    if not rows:
        raise RuntimeError('No line samples found.')

    groups = [row['group_id'] for row in rows]
    split_indices = group_split(
        groups,
        train_size=args.train_size,
        val_size=args.val_size,
        test_size=args.test_size,
        seed=args.seed,
    )

    texts = [row['context_text'] for row in rows]
    labels = np.asarray([row['is_target'] for row in rows], dtype=int)
    train_texts = [texts[index] for index in split_indices.train]
    tokenizer = build_tokenizer(train_texts)
    encoded = encode(tokenizer, texts, args.maxlen)

    output_dir = os.path.dirname(args.dataset_csv) or '.'
    np.save(os.path.join(output_dir, 'X_train_lines.npy'), encoded[split_indices.train])
    np.save(os.path.join(output_dir, 'y_train_lines.npy'), labels[split_indices.train])
    np.save(os.path.join(output_dir, 'X_val_lines.npy'), encoded[split_indices.val])
    np.save(os.path.join(output_dir, 'y_val_lines.npy'), labels[split_indices.val])
    np.save(os.path.join(output_dir, 'X_test_lines.npy'), encoded[split_indices.test])
    np.save(os.path.join(output_dir, 'y_test_lines.npy'), labels[split_indices.test])
    np.save(os.path.join(output_dir, 'train_line_idx.npy'), split_indices.train)
    np.save(os.path.join(output_dir, 'val_line_idx.npy'), split_indices.val)
    np.save(os.path.join(output_dir, 'test_line_idx.npy'), split_indices.test)
    save_tokenizer(tokenizer, os.path.join(output_dir, 'tokenizer_lines.pkl'))

    manifest_path = os.path.join(output_dir, 'line_manifest.csv')
    with open(manifest_path, 'w', newline='', encoding='utf-8') as file_obj:
        writer = csv.DictWriter(
            file_obj,
            fieldnames=[
                'index',
                'split',
                'function_index',
                'function_name',
                'group_id',
                'line_number',
                'is_target',
                'origin',
                'context_text',
            ],
        )
        writer.writeheader()
        index_to_split = {index: 'train' for index in split_indices.train}
        index_to_split.update({index: 'val' for index in split_indices.val})
        index_to_split.update({index: 'test' for index in split_indices.test})
        for index, row in enumerate(rows):
            writer.writerow({
                'index': index,
                'split': index_to_split[index],
                **row,
            })

    vocab_size = len(tokenizer.word_index) + 1
    stats = (
        f'vocab_size={vocab_size}\n'
        f'maxlen={args.maxlen}\n'
        f'radius={args.radius}\n'
        f'n_functions={n_functions}\n'
        f'n_line_samples={len(rows)}\n'
        f'n_positive_lines={int(labels.sum())}\n'
        f'train_samples={len(split_indices.train)}\n'
        f'val_samples={len(split_indices.val)}\n'
        f'test_samples={len(split_indices.test)}\n'
        f'seed={args.seed}\n'
    )
    with open(os.path.join(output_dir, 'stats_lines.txt'), 'w', encoding='utf-8') as file_obj:
        file_obj.write(stats)

    print(f'Functions: {n_functions}')
    print(f'Line samples: {len(rows)} ({int(labels.sum())} positive, {int((labels == 0).sum())} negative)')
    print(
        f'Splits: train={len(split_indices.train)} '
        f'val={len(split_indices.val)} test={len(split_indices.test)}'
    )
    print(f'Output: {output_dir}')


if __name__ == '__main__':
    main()
