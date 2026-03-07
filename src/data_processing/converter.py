import csv
import os
from typing import List, Dict, Any

from .parser import extract_java_functions
from .detector import contains_sql, is_safe, find_vulnerable_line, get_fix
from .config import CSV_FIELDNAMES


def process_file(filepath: str) -> List[Dict[str, Any]]:
    with open(filepath, 'r', encoding='utf-8') as f:
        content = f.read()

    entries = []
    for func in extract_java_functions(content):
        if not contains_sql(func['body']):
            continue
        body = func['body']
        if is_safe(body):
            entries.append({'code_snippet': body, 'is_vulnerable': 0, 'vulnerable_line': '', 'fix_suggestion': ''})
        else:
            vuln = find_vulnerable_line(body)
            entries.append({
                'code_snippet': body,
                'is_vulnerable': 1 if vuln else 0,
                'vulnerable_line': vuln or '',
                'fix_suggestion': get_fix(vuln) or '' if vuln else ''
            })
    return entries


def convert_dataset(input_dir: str, output_csv: str, verbose: bool = False) -> Dict[str, Any]:
    java_files = [
        os.path.join(root, f)
        for root, _, files in os.walk(input_dir)
        for f in files if f.endswith('.java')
    ]

    all_entries, processed, skipped = [], 0, 0

    for i, filepath in enumerate(java_files, 1):
        if verbose:
            print(f"[{i}/{len(java_files)}] {os.path.basename(filepath)}", end=' ')
        try:
            entries = process_file(filepath)
            all_entries.extend(entries)
            processed += 1
            if verbose:
                print(f"OK - {len(entries)} entree(s)")
        except Exception as e:
            skipped += 1
            if verbose:
                print(f"ERREUR: {e}")

    unique = list({(e['code_snippet'], e['is_vulnerable'], e['vulnerable_line']): e for e in all_entries}.values())

    with open(output_csv, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDNAMES)
        writer.writeheader()
        writer.writerows(unique)

    vulnerable = sum(1 for e in unique if e['is_vulnerable'] == 1)
    return {
        'processed_files': processed,
        'skipped_files': skipped,
        'total_entries': len(unique),
        'duplicates_removed': len(all_entries) - len(unique),
        'vulnerable_count': vulnerable,
        'safe_count': len(unique) - vulnerable,
        'output_file': output_csv
    }
