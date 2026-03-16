"""Store deterministic tokenization utilities."""

from __future__ import annotations

import pickle
from dataclasses import dataclass
from typing import Dict, List

import numpy as np


PAD_ID = 0
OOV_TOKEN = '<OOV>'
_SPECIAL_TOKENS = ['METHOD_START', 'METHOD_END']


@dataclass
class FixedTokenizer:
    """Store a simple deterministic tokenizer."""

    word_index: Dict[str, int]
    index_word: Dict[int, str]
    oov_token: str = OOV_TOKEN

    def texts_to_sequences(self, texts: List[str]) -> List[List[int]]:
        """Convert texts to id sequences."""
        sequences: List[List[int]] = []
        oov_id = self.word_index[self.oov_token]
        for text in texts:
            tokens = text.split()
            sequences.append([self.word_index.get(token, oov_id) for token in tokens])
        return sequences


def build_tokenizer(texts: List[str]) -> FixedTokenizer:
    """Fit and return a deterministic tokenizer."""
    observed = {token for text in texts for token in text.split() if token}
    ordered_tokens = [token for token in _SPECIAL_TOKENS if token in observed]
    ordered_tokens.extend(sorted(observed.difference(ordered_tokens)))

    word_index = {OOV_TOKEN: 1}
    for token in ordered_tokens:
        word_index[token] = len(word_index) + 1

    index_word = {index: token for token, index in word_index.items()}
    return FixedTokenizer(word_index=word_index, index_word=index_word)


def encode(tokenizer: FixedTokenizer, texts: List[str], maxlen: int) -> np.ndarray:
    """Convert texts to a padded integer matrix."""
    sequences = tokenizer.texts_to_sequences(texts)
    encoded = np.zeros((len(sequences), maxlen), dtype=np.int32)

    for row, sequence in enumerate(sequences):
        trimmed = sequence[:maxlen]
        if trimmed:
            encoded[row, : len(trimmed)] = trimmed

    return encoded


def save_tokenizer(tokenizer: FixedTokenizer, path: str) -> None:
    """Save one tokenizer."""
    with open(path, 'wb') as file_obj:
        pickle.dump(tokenizer, file_obj)


def load_tokenizer(path: str) -> FixedTokenizer:
    """Load one tokenizer."""
    with open(path, 'rb') as file_obj:
        return pickle.load(file_obj)
