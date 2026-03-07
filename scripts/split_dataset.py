"""
Usage: python scripts/split_dataset.py <input_csv> [--train 0.8] [--val 0.1] [--test 0.1]
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.data_processing.splitter import split_dataset


def parse_args():
    if len(sys.argv) < 2:
        print("Usage: python scripts/split_dataset.py <input_csv> [--train 0.8] [--val 0.1] [--test 0.1]")
        sys.exit(1)

    input_csv = sys.argv[1]
    if not os.path.exists(input_csv):
        print(f"ERREUR: {input_csv} n'existe pas")
        sys.exit(1)

    ratios = {'train': 0.8, 'val': 0.1, 'test': 0.1}
    i = 2
    while i < len(sys.argv) - 1:
        key = sys.argv[i].lstrip('-')
        if key in ratios:
            ratios[key] = float(sys.argv[i + 1])
            i += 2
        else:
            i += 1

    return input_csv, ratios


def main():
    input_csv, ratios = parse_args()
    stats = split_dataset(input_csv, **ratios)

    print(f"Total: {stats['total']} exemples")
    for k in ('train', 'val', 'test'):
        print(f"  {k:5}: {stats[k]:4} ({stats[k]/stats['total']*100:.1f}%) -> {stats[f'{k}_file']}")


if __name__ == "__main__":
    main()
