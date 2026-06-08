"""
Tokenize the dataset for RNN input and persist deterministic splits.

Arguments:
    dataset_csv    CSV produced by 01_build_dataset.py
    --maxlen N     Sequence length after padding (default: 256)
    --seed N       Random seed for the split generation (default: 42)
    --train_size F Train split ratio (default: 0.7)
    --val_size F   Validation split ratio (default: 0.1)
    --test_size F  Test split ratio (default: 0.2)
"""

from __future__ import annotations

import argparse
import csv
import os
import sys

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from src.dataset.splits import structural_group_id, stratified_group_split
from src.dataset.tokenizer import build_tokenizer, encode, save_tokenizer
from src.preprocessing.code import preprocess


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Tokenize the SQL injection dataset.')
    parser.add_argument('dataset_csv', help='Input CSV (code_snippet, is_vulnerable)')
    parser.add_argument('--maxlen', type=int, default=256,
                        help='Padded sequence length (default: 256)')
    parser.add_argument('--seed', type=int, default=57,
                        help='Random seed for grouped split generation (default: 42)')
    parser.add_argument('--train_size', type=float, default=0.7,
                        help='Training split ratio (default: 0.7)')
    parser.add_argument('--val_size', type=float, default=0.1,
                        help='Validation split ratio (default: 0.1)')
    parser.add_argument('--test_size', type=float, default=0.2,
                        help='Test split ratio (default: 0.2)')
    return parser.parse_args()


def _load_rows(path: str) -> tuple[list[str], list[str], np.ndarray, int]:
    snippets: list[str] = []
    texts: list[str] = []
    labels: list[int] = []
    dropped = 0

    with open(path, newline='', encoding='utf-8') as f:
        for row in csv.DictReader(f):
            snippet = row['code_snippet']
            processed = preprocess(snippet)
            if not processed:
                dropped += 1
                continue
            snippets.append(snippet)
            texts.append(processed)
            labels.append(int(row['is_vulnerable']))

    return snippets, texts, np.asarray(labels, dtype=int), dropped


def main() -> None:
    args = parse_args()

    raw_snippets, texts, y, dropped = _load_rows(args.dataset_csv)
    groups = [f"{label}:{structural_group_id(text)}" for text, label in zip(texts, y)]
    split_indices = stratified_group_split(
        y,
        groups,
        train_size=args.train_size,
        val_size=args.val_size,
        test_size=args.test_size,
        seed=args.seed,
    )

    train_texts = [texts[i] for i in split_indices.train]
    tokenizer = build_tokenizer(train_texts)
    X_seq = encode(tokenizer, texts, args.maxlen)

    output_dir = os.path.dirname(args.dataset_csv) or '.'
    np.save(os.path.join(output_dir, 'X_train.npy'), X_seq[split_indices.train])
    np.save(os.path.join(output_dir, 'y_train.npy'), y[split_indices.train])
    np.save(os.path.join(output_dir, 'X_val.npy'), X_seq[split_indices.val])
    np.save(os.path.join(output_dir, 'y_val.npy'), y[split_indices.val])
    np.save(os.path.join(output_dir, 'X_test.npy'), X_seq[split_indices.test])
    np.save(os.path.join(output_dir, 'y_test.npy'), y[split_indices.test])
    np.save(os.path.join(output_dir, 'train_idx.npy'), split_indices.train)
    np.save(os.path.join(output_dir, 'val_idx.npy'), split_indices.val)
    np.save(os.path.join(output_dir, 'test_idx.npy'), split_indices.test)
    save_tokenizer(tokenizer, os.path.join(output_dir, 'tokenizer.pkl'))

    split_manifest_path = os.path.join(output_dir, 'split_manifest.csv')
    with open(split_manifest_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(
            f,
            fieldnames=['index', 'split', 'group_id', 'is_vulnerable', 'preprocessed'],
        )
        writer.writeheader()
        index_to_split = {idx: 'train' for idx in split_indices.train}
        index_to_split.update({idx: 'val' for idx in split_indices.val})
        index_to_split.update({idx: 'test' for idx in split_indices.test})
        for idx, (group_id, label, text) in enumerate(zip(groups, y, texts)):
            writer.writerow({
                'index': idx,
                'split': index_to_split[idx],
                'group_id': group_id,
                'is_vulnerable': int(label),
                'preprocessed': text,
            })

    vocab_size = len(tokenizer.word_index) + 1
    stats = (
        f"vocab_size={vocab_size}\n"
        f"maxlen={args.maxlen}\n"
        f"n_samples={len(texts)}\n"
        f"n_vulnerable={int(y.sum())}\n"
        f"n_dropped_empty={dropped}\n"
        f"train_samples={len(split_indices.train)}\n"
        f"val_samples={len(split_indices.val)}\n"
        f"test_samples={len(split_indices.test)}\n"
        f"seed={args.seed}\n"
    )
    with open(os.path.join(output_dir, 'stats.txt'), 'w', encoding='utf-8') as f:
        f.write(stats)

    print(f"Samples: {len(texts)} ({int(y.sum())} vulnerable, {int((y == 0).sum())} safe)")
    print(f"Dropped empty snippets: {dropped}")
    print(f"Vocab size: {vocab_size}")
    print(f"Splits: train={len(split_indices.train)} val={len(split_indices.val)} test={len(split_indices.test)}")
    print(f"Output: {output_dir}")


if __name__ == '__main__':
    main()
