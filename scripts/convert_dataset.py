"""
Usage: python scripts/convert_dataset.py <input_dir> <output_csv> [--verbose]
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.data_processing.converter import convert_dataset


def main():
    if len(sys.argv) < 3:
        print("Usage: python scripts/convert_dataset.py <input_dir> <output_csv> [--verbose]")
        sys.exit(1)

    input_dir, output_csv = sys.argv[1], sys.argv[2]
    verbose = '--verbose' in sys.argv

    if not os.path.exists(input_dir):
        print(f"ERREUR: {input_dir} n'existe pas")
        sys.exit(1)

    os.makedirs(os.path.dirname(output_csv), exist_ok=True) if os.path.dirname(output_csv) else None

    stats = convert_dataset(input_dir, output_csv, verbose=verbose)

    print(f"\nFichiers: {stats['processed_files']} traites, {stats['skipped_files']} ignores")
    print(f"Entrees:  {stats['total_entries']} ({stats['vulnerable_count']} vulnerables, {stats['safe_count']} sures)")
    if stats['duplicates_removed']:
        print(f"Doublons supprimes: {stats['duplicates_removed']}")
    print(f"Output:   {stats['output_file']}")


if __name__ == "__main__":
    main()
