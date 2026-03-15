"""
Sequence tokenization and padding utilities.

Wraps Keras Tokenizer to convert preprocessed code snippets
into fixed-length integer sequences suitable for RNN input.
"""

import pickle
from typing import List

import numpy as np
import tensorflow as tf


def build_tokenizer(texts: List[str]) -> tf.keras.preprocessing.text.Tokenizer:
    """Fit and return a Keras Tokenizer on the given corpus."""
    tokenizer = tf.keras.preprocessing.text.Tokenizer(oov_token='<OOV>')
    tokenizer.fit_on_texts(texts)
    return tokenizer


def encode(tokenizer: tf.keras.preprocessing.text.Tokenizer, texts: List[str], maxlen: int) -> np.ndarray:
    """Convert texts to a padded integer sequence matrix.

    Args:
        tokenizer: A fitted Keras Tokenizer.
        texts:     List of preprocessed code snippets.
        maxlen:    Sequence length after padding/truncation.

    Returns:
        Array of shape (n_samples, maxlen).
    """
    sequences = tokenizer.texts_to_sequences(texts)
    return tf.keras.preprocessing.sequence.pad_sequences(sequences, maxlen=maxlen, padding='post', truncating='post')


def save_tokenizer(tokenizer: tf.keras.preprocessing.text.Tokenizer, path: str) -> None:
    with open(path, 'wb') as f:
        pickle.dump(tokenizer, f)


def load_tokenizer(path: str) -> tf.keras.preprocessing.text.Tokenizer:
    with open(path, 'rb') as f:
        return pickle.load(f)
