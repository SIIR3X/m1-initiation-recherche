"""
Tokenize the dataset for RNN input and persist deterministic splits.

Arguments:
    dataset_csv    CSV produced by 01_build_dataset.py
    --maxlen N     Sequence length after padding (default: 150)
    --seed N       Random seed for the split generation (default: 42)
    --train_size F Train split ratio (default: 0.7)
    --val_size F   Validation split ratio (default: 0.1)
    --test_size F  Test split ratio (default: 0.2)
"""

import argparse
import csv
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.preprocessing.code import preprocess
from src.dataset.tokenizer import build_tokenizer, encode, save_tokenizer
from src.dataset.splits import structural_group_id, stratified_group_split


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Tokenize the SQL injection dataset.')
    parser.add_argument('dataset_csv', help='Input CSV (code_snippet, is_vulnerable)')
    parser.add_argument('--maxlen', type=int, default=150,
                        help='Padded sequence length (default: 150)')
    parser.add_argument('--seed', type=int, default=42,
                        help='Random seed for grouped split generation (default: 42)')
    parser.add_argument('--train_size', type=float, default=0.7,
                        help='Training split ratio (default: 0.7)')
    parser.add_argument('--val_size', type=float, default=0.1,
                        help='Validation split ratio (default: 0.1)')
    parser.add_argument('--test_size', type=float, default=0.2,
                        help='Test split ratio (default: 0.2)')
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    df = pd.read_csv(args.dataset_csv)
    texts = df['code_snippet'].apply(preprocess).tolist()
    y = df['is_vulnerable'].astype(int).values
    groups = [f"{label}:{structural_group_id(snippet)}" for snippet, label in zip(texts, y)]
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
        writer = csv.DictWriter(f, fieldnames=['index', 'split', 'group_id', 'is_vulnerable'])
        writer.writeheader()
        index_to_split = {idx: 'train' for idx in split_indices.train}
        index_to_split.update({idx: 'val' for idx in split_indices.val})
        index_to_split.update({idx: 'test' for idx in split_indices.test})
        for idx, (group_id, label) in enumerate(zip(groups, y)):
            writer.writerow({
                'index': idx,
                'split': index_to_split[idx],
                'group_id': group_id,
                'is_vulnerable': int(label),
            })

    vocab_size = len(tokenizer.word_index) + 1
    stats = (
        f"vocab_size={vocab_size}\n"
        f"maxlen={args.maxlen}\n"
        f"n_samples={len(df)}\n"
        f"n_vulnerable={int(y.sum())}\n"
        f"train_samples={len(split_indices.train)}\n"
        f"val_samples={len(split_indices.val)}\n"
        f"test_samples={len(split_indices.test)}\n"
        f"seed={args.seed}\n"
    )
    with open(os.path.join(output_dir, 'stats.txt'), 'w') as f:
        f.write(stats)

    print(f"Samples: {len(df)} ({int(y.sum())} vulnerable, {int((y == 0).sum())} safe)")
    print(f"Vocab size: {vocab_size}")
    print(f"Splits: train={len(split_indices.train)} val={len(split_indices.val)} test={len(split_indices.test)}")
    print(f"Output: {output_dir}")


if __name__ == '__main__':
    main()
