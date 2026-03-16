"""
Vanilla RNN model builder for SQL injection detection.

Builds a simple sequential model: Embedding -> SimpleRNN -> Dense.
Padding is masked so the recurrent layer only reads real tokens.
"""

import tensorflow as tf


def build_model(
    vocab_size: int,
    maxlen: int,
    embedding_dim: int = 64,
    rnn_units: int = 64,
    dropout: float = 0.3,
) -> tf.keras.Sequential:
    """Build and compile a vanilla RNN model.

    Args:
        vocab_size:    Number of unique tokens in the vocabulary (+ 1 for padding).
        maxlen:        Fixed input sequence length.
        embedding_dim: Embedding vector size.
        rnn_units:     Number of SimpleRNN hidden units.
        dropout:       Dropout rate applied after the RNN layer.

    Returns:
        A compiled Keras Sequential model.
    """
    model = tf.keras.Sequential([
        tf.keras.layers.Embedding(
            input_dim=vocab_size,
            output_dim=embedding_dim,
            mask_zero=True,
        ),
        tf.keras.layers.SimpleRNN(rnn_units),
        tf.keras.layers.Dropout(dropout),
        tf.keras.layers.Dense(1, activation='sigmoid'),
    ])
    model.build(input_shape=(None, maxlen))
    model.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
    return model
