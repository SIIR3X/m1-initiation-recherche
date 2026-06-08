"""
Recurrent model builder for SQL injection detection.

Builds a simple sequential model: Embedding -> RNN layer -> Dense.
Padding is masked so the recurrent layer only reads real tokens.
"""

import tensorflow as tf


def _build_recurrent_layer(cell_type: str, rnn_units: int) -> tf.keras.layers.Layer:
    """Build one recurrent layer."""
    if cell_type == 'simple_rnn':
        return tf.keras.layers.SimpleRNN(rnn_units)
    if cell_type == 'lstm':
        return tf.keras.layers.LSTM(rnn_units)
    raise ValueError(f'Unsupported cell_type: {cell_type}')


def build_model(
    vocab_size: int,
    maxlen: int,
    embedding_dim: int = 64,
    rnn_units: int = 64,
    dropout: float = 0.3,
    cell_type: str = 'simple_rnn',
    learning_rate: float = 0.001,
) -> tf.keras.Sequential:
    """Build and compile one recurrent model.

    Args:
        vocab_size:     Number of unique tokens in the vocabulary (+ 1 for padding).
        maxlen:         Fixed input sequence length.
        embedding_dim:  Embedding vector size.
        rnn_units:      Number of recurrent hidden units.
        dropout:        Dropout rate applied after the RNN layer.
        cell_type:      Recurrent cell type.
        learning_rate:  Adam learning rate.

    Returns:
        A compiled Keras Sequential model.
    """
    model = tf.keras.Sequential([
        tf.keras.layers.Embedding(
            input_dim=vocab_size,
            output_dim=embedding_dim,
            mask_zero=True,
        ),
        _build_recurrent_layer(cell_type, rnn_units),
        tf.keras.layers.Dropout(dropout),
        tf.keras.layers.Dense(1, activation='sigmoid'),
    ])
    model.build(input_shape=(None, maxlen))
    model.compile(
        optimizer=tf.keras.optimizers.Adam(learning_rate=learning_rate),
        loss='binary_crossentropy',
        metrics=['accuracy'],
    )
    return model
