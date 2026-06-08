"""
Build the labeled dataset from Juliet Java files.

Arguments:
    input_dir        Root directory of the Juliet dataset (.java files)
    output_csv       Destination CSV file (columns: code_snippet, is_vulnerable)
    --n_total N      Target total number of entries after augmentation (default: no augmentation)
    --safe_pct F     Target percentage of safe entries, e.g. 50 for 50/50 (default: 50)
    --seed N         Random seed for augmentation (default: 42)
"""

import argparse
import csv
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))

from src.parsing.juliet import collect_entries
from src.dataset.augmentation import generate


MIN_SYNTHETIC_PER_CLASS = 1000


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Build the SQL injection dataset.')
    parser.add_argument('input_dir', help='Root directory of Juliet .java files')
    parser.add_argument('output_csv', help='Output CSV path')
    parser.add_argument('--n_total', type=int, default=None,
                        help='Target total entries after augmentation (default: no augmentation)')
    parser.add_argument('--safe_pct', type=float, default=50.0,
                        help='Target %% of safe entries (default: 50)')
    parser.add_argument('--seed', type=int, default=57,
                        help='Random seed for augmentation (default: 42)')
    return parser.parse_args()


def deduplicate(entries: list) -> list:
    seen = set()
    unique = []
    for entry in entries:
        key = (entry['code_snippet'], entry['is_vulnerable'])
        if key not in seen:
            seen.add(key)
            unique.append(entry)
    return unique


def main() -> None:
    args = parse_args()
    random.seed(args.seed)

    entries = collect_entries(args.input_dir)
    entries = deduplicate(entries)

    n_safe = sum(1 for e in entries if not e['is_vulnerable'])
    n_vuln = sum(1 for e in entries if e['is_vulnerable'])
    print(f"Juliet: {len(entries)} entries ({n_vuln} vulnerable, {n_safe} safe) "
          f"— {100 * n_safe / len(entries):.1f}% safe")

    if args.n_total is not None:
        if not (0 < args.safe_pct < 100):
            print("Error: --safe_pct must be between 0 and 100 (exclusive).")
            sys.exit(1)

        target_safe = int(args.n_total * args.safe_pct / 100)
        target_vuln = args.n_total - target_safe
        synthetic_safe_budget = min(MIN_SYNTHETIC_PER_CLASS, target_safe)
        synthetic_vuln_budget = min(MIN_SYNTHETIC_PER_CLASS, target_vuln)

        safe_entries = [entry for entry in entries if not entry['is_vulnerable']]
        vuln_entries = [entry for entry in entries if entry['is_vulnerable']]
        random.shuffle(safe_entries)
        random.shuffle(vuln_entries)

        max_safe_from_source = max(0, target_safe - synthetic_safe_budget)
        max_vuln_from_source = max(0, target_vuln - synthetic_vuln_budget)
        if len(safe_entries) > max_safe_from_source:
            safe_entries = safe_entries[:max_safe_from_source]
        if len(vuln_entries) > max_vuln_from_source:
            vuln_entries = vuln_entries[:max_vuln_from_source]

        entries = safe_entries + vuln_entries
        random.shuffle(entries)

        n_safe = sum(1 for e in entries if not e['is_vulnerable'])
        n_vuln = sum(1 for e in entries if e['is_vulnerable'])
        n_gen_safe = max(0, target_safe - n_safe)
        n_gen_vuln = max(0, target_vuln - n_vuln)

        print(f"Target: {args.n_total} entries ({target_vuln} vulnerable, {target_safe} safe) "
              f"— {args.safe_pct:.1f}% safe")
        print(f"Generating: {n_gen_vuln} vulnerable + {n_gen_safe} safe synthetic entries...")

        extra_seed = 0
        while n_gen_safe > 0 or n_gen_vuln > 0:
            augmented = generate(
                n_safe=n_gen_safe,
                n_vuln=n_gen_vuln,
                seed=args.seed + extra_seed,
            )
            before = len(entries)
            entries = deduplicate(entries + augmented)

            n_safe = sum(1 for e in entries if not e['is_vulnerable'])
            n_vuln = sum(1 for e in entries if e['is_vulnerable'])
            n_gen_safe = max(0, target_safe - n_safe)
            n_gen_vuln = max(0, target_vuln - n_vuln)
            extra_seed += 1

            if len(entries) == before:
                break

        if n_gen_safe > 0 or n_gen_vuln > 0:
            print(f"Warning: could not fully reach target after deduplication "
                  f"({n_gen_vuln} vulnerable + {n_gen_safe} safe still missing).")

    random.shuffle(entries)

    os.makedirs(os.path.dirname(args.output_csv) or '.', exist_ok=True)
    with open(args.output_csv, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['code_snippet', 'is_vulnerable'])
        writer.writeheader()
        writer.writerows(entries)

    n_vuln_final = sum(e['is_vulnerable'] for e in entries)
    n_safe_final = len(entries) - n_vuln_final
    print(f"Final dataset: {len(entries)} entries "
          f"({n_vuln_final} vulnerable, {n_safe_final} safe) "
          f"— {100 * n_safe_final / len(entries):.1f}% safe")
    print(f"Output: {args.output_csv}")


if __name__ == '__main__':
    main()
