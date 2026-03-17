"""
Dataset splitting helpers with normalized grouping.

Groups are split as indivisible units to reduce near-duplicate leakage across
train, validation, and test while preserving class balance as much as possible.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Iterable

import numpy as np
from sklearn.model_selection import train_test_split


@dataclass(frozen=True)
class SplitIndices:
    train: np.ndarray
    val: np.ndarray
    test: np.ndarray


def structural_group_id(text: str) -> str:
    """Return a normalized fingerprint used to group duplicate snippets together."""
    normalized = " ".join(str(text).split())
    return hashlib.md5(normalized.encode("utf-8")).hexdigest()


def _indices_for_groups(group_arr: np.ndarray, selected_groups: np.ndarray) -> np.ndarray:
    mask = np.isin(group_arr, selected_groups)
    return np.flatnonzero(mask)


def stratified_group_split(
    labels: Iterable[int],
    groups: Iterable[str],
    *,
    train_size: float = 0.7,
    val_size: float = 0.1,
    test_size: float = 0.2,
    seed: int = 42,
) -> SplitIndices:
    """Create train/val/test indices while keeping each group in one split."""
    if not np.isclose(train_size + val_size + test_size, 1.0):
        raise ValueError("train_size + val_size + test_size must equal 1.0")

    y = np.asarray(list(labels), dtype=int)
    group_arr = np.asarray(list(groups))
    if len(y) != len(group_arr):
        raise ValueError("labels and groups must have the same length")

    unique_groups, inverse = np.unique(group_arr, return_inverse=True)
    group_labels = np.zeros(len(unique_groups), dtype=int)
    for group_idx in range(len(unique_groups)):
        labels_in_group = y[inverse == group_idx]
        if len(np.unique(labels_in_group)) != 1:
            raise ValueError("Each group must belong to a single class")
        group_labels[group_idx] = labels_in_group[0]

    train_groups, temp_groups = train_test_split(
        unique_groups,
        train_size=train_size,
        random_state=seed,
        stratify=group_labels,
        shuffle=True,
    )

    temp_mask = np.isin(unique_groups, temp_groups)
    temp_labels = group_labels[temp_mask]
    val_ratio_within_temp = val_size / (val_size + test_size)
    val_groups, test_groups = train_test_split(
        temp_groups,
        train_size=val_ratio_within_temp,
        random_state=seed,
        stratify=temp_labels,
        shuffle=True,
    )

    return SplitIndices(
        train=np.asarray(sorted(_indices_for_groups(group_arr, train_groups)), dtype=int),
        val=np.asarray(sorted(_indices_for_groups(group_arr, val_groups)), dtype=int),
        test=np.asarray(sorted(_indices_for_groups(group_arr, test_groups)), dtype=int),
    )


def group_split(
    groups: Iterable[str],
    *,
    train_size: float = 0.7,
    val_size: float = 0.1,
    test_size: float = 0.2,
    seed: int = 42,
) -> SplitIndices:
    """Create train/val/test indices while keeping each group in one split."""
    if not np.isclose(train_size + val_size + test_size, 1.0):
        raise ValueError("train_size + val_size + test_size must equal 1.0")

    group_arr = np.asarray(list(groups))
    unique_groups = np.unique(group_arr)

    train_groups, temp_groups = train_test_split(
        unique_groups,
        train_size=train_size,
        random_state=seed,
        shuffle=True,
    )

    val_ratio_within_temp = val_size / (val_size + test_size)
    val_groups, test_groups = train_test_split(
        temp_groups,
        train_size=val_ratio_within_temp,
        random_state=seed,
        shuffle=True,
    )

    return SplitIndices(
        train=np.asarray(sorted(_indices_for_groups(group_arr, train_groups)), dtype=int),
        val=np.asarray(sorted(_indices_for_groups(group_arr, val_groups)), dtype=int),
        test=np.asarray(sorted(_indices_for_groups(group_arr, test_groups)), dtype=int),
    )
