"""
Build the vulnerable-only dataset for model 2 line localization.

Arguments:
    input_dir        Root directory of the Juliet dataset (.java files)
    output_csv       Destination CSV file
    --n_total N      Target total number of vulnerable functions
    --seed N         Random seed for augmentation
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from src.localization.dataset import (
    collect_vulnerable_records,
    deduplicate,
    generate_vulnerable_records,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Build the localization dataset.')
    parser.add_argument('input_dir', help='Root directory of Juliet .java files')
    parser.add_argument('output_csv', help='Output CSV path')
    parser.add_argument('--n_total', type=int, default=None, help='Target number of vulnerable functions')
    parser.add_argument('--seed', type=int, default=42, help='Random seed for augmentation')
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    random.seed(args.seed)

    records = collect_vulnerable_records(args.input_dir)
    print(f'Juliet vulnerable functions: {len(records)}')

    if args.n_total is not None and len(records) < args.n_total:
        missing = args.n_total - len(records)
        print(f'Generating {missing} vulnerable synthetic functions...')
        augmented = generate_vulnerable_records(missing, seed=args.seed)
        records = deduplicate(records + augmented)

    if args.n_total is not None and len(records) > args.n_total:
        random.shuffle(records)
        records = records[: args.n_total]

    os.makedirs(os.path.dirname(args.output_csv) or '.', exist_ok=True)
    with open(args.output_csv, 'w', newline='', encoding='utf-8') as file_obj:
        writer = csv.DictWriter(
            file_obj,
            fieldnames=[
                'function_name',
                'function_source',
                'vulnerable_lines',
                'n_vulnerable_lines',
                'origin',
            ],
        )
        writer.writeheader()
        writer.writerows(records)

    print(f'Final vulnerable functions: {len(records)}')
    print(f'Output: {args.output_csv}')


if __name__ == '__main__':
    main()
