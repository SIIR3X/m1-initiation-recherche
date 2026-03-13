"""
Tokenize the dataset for RNN input.

Arguments:
    dataset_csv  CSV produced by 01_build_dataset.py
    --maxlen N   Sequence length after padding (default: 150)
"""

import argparse
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.preprocessing.code import preprocess
from src.dataset.tokenizer import build_tokenizer, encode, save_tokenizer


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Tokenize the SQL injection dataset.')
    parser.add_argument('dataset_csv', help='Input CSV (code_snippet, is_vulnerable)')
    parser.add_argument('--maxlen', type=int, default=150,
                        help='Padded sequence length (default: 150)')
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    df = pd.read_csv(args.dataset_csv)
    texts = df['code_snippet'].apply(preprocess).tolist()
    y = df['is_vulnerable'].values

    tokenizer = build_tokenizer(texts)
    X_seq = encode(tokenizer, texts, args.maxlen)

    output_dir = os.path.dirname(args.dataset_csv) or '.'
    np.save(os.path.join(output_dir, 'X_seq.npy'), X_seq)
    np.save(os.path.join(output_dir, 'y.npy'), y)
    save_tokenizer(tokenizer, os.path.join(output_dir, 'tokenizer.pkl'))

    vocab_size = len(tokenizer.word_index) + 1
    stats = (
        f"vocab_size={vocab_size}\n"
        f"maxlen={args.maxlen}\n"
        f"n_samples={len(df)}\n"
        f"n_vulnerable={int(y.sum())}\n"
    )
    with open(os.path.join(output_dir, 'stats.txt'), 'w') as f:
        f.write(stats)

    print(f"Samples: {len(df)} ({int(y.sum())} vulnerable, {int((y == 0).sum())} safe)")
    print(f"Vocab size: {vocab_size}")
    print(f"Output: {output_dir}")


if __name__ == '__main__':
    main()
