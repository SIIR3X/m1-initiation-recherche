"""Generate synthetic samples for the dataset."""

from __future__ import annotations

import random
from typing import Any, Dict, List

from src.dataset.augmentation_builders import SAFE_FAMILIES, VULN_FAMILIES, build_context
from src.preprocessing.code import is_structurally_vulnerable, preprocess


def _validated_row(snippet: str, expected_label: int) -> Dict[str, Any] | None:
    if not preprocess(snippet):
        return None

    actual_label = int(is_structurally_vulnerable(snippet))
    if actual_label != expected_label:
        return None

    return {'code_snippet': snippet, 'is_vulnerable': expected_label}


def _generate_rows(
    rng: random.Random,
    count: int,
    families: List,
    expected_label: int,
    seen: set[str],
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    attempts = 0
    max_attempts = max(500, count * 60)

    while len(rows) < count and attempts < max_attempts:
        # Rotate on attempts so generation keeps exploring families
        # even when one family starts returning duplicates.
        family = families[attempts % len(families)]
        context = build_context(rng, attempts)
        snippet = family(rng, context)
        row = _validated_row(snippet, expected_label)
        attempts += 1

        if row is None or row['code_snippet'] in seen:
            continue

        seen.add(row['code_snippet'])
        rows.append(row)

    if len(rows) < count:
        raise RuntimeError(
            f'Unable to generate enough class={expected_label} samples '
            f'({len(rows)}/{count}).'
        )

    return rows


def generate(n_safe: int, n_vuln: int, seed: int = 42) -> List[Dict[str, Any]]:
    """Generate consistent synthetic samples."""
    rng = random.Random(seed)
    seen: set[str] = set()

    rows = _generate_rows(rng, n_safe, SAFE_FAMILIES, 0, seen)
    rows.extend(_generate_rows(rng, n_vuln, VULN_FAMILIES, 1, seen))
    return rows
