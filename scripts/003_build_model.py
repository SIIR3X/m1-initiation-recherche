"""
Construit un modèle hybride BiLSTM + features binaires.
Utilise l'API fonctionnelle Keras.

Produit :
  - model.keras

Usage: python3 003_build_model.py [--embedding_dim 64] [--lstm_units 64] [--dropout 0.4]
"""

import os
import sys
import pickle
from tensorflow.keras.models import Model
from tensorflow.keras.layers import (
    Input, Embedding, Bidirectional, LSTM,
    Dropout, Dense, Concatenate
)
from tensorflow.keras.regularizers import l2


def build_model(vocab_size, maxlen, n_features, embedding_dim, lstm_units, dropout, l2_reg):
    # Branche séquentielle (BiLSTM)
    seq_input = Input(shape=(maxlen,), name='seq_input')
    x = Embedding(input_dim=vocab_size, output_dim=embedding_dim)(seq_input)
    x = Bidirectional(LSTM(lstm_units, return_sequences=True,
                           kernel_regularizer=l2(l2_reg),
                           recurrent_regularizer=l2(l2_reg)))(x)
    x = Dropout(dropout)(x)
    x = Bidirectional(LSTM(lstm_units // 2,
                           kernel_regularizer=l2(l2_reg),
                           recurrent_regularizer=l2(l2_reg)))(x)
    x = Dropout(dropout)(x)

    # Branche features binaires (MLP)
    feat_input = Input(shape=(n_features,), name='feat_input')
    f = Dense(32, activation='relu', kernel_regularizer=l2(l2_reg))(feat_input)
    f = Dropout(dropout)(f)

    # Fusion
    combined = Concatenate()([x, f])
    combined = Dense(32, activation='relu', kernel_regularizer=l2(l2_reg))(combined)
    output   = Dense(1, activation='sigmoid')(combined)

    model = Model(inputs=[seq_input, feat_input], outputs=output)
    model.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
    return model


def main():
    embedding_dim = 64
    lstm_units    = 64
    dropout       = 0.4
    l2_reg        = 0.0005

    for i, arg in enumerate(sys.argv):
        if arg == '--embedding_dim' and i + 1 < len(sys.argv):
            embedding_dim = int(sys.argv[i + 1])
        if arg == '--lstm_units' and i + 1 < len(sys.argv):
            lstm_units = int(sys.argv[i + 1])
        if arg == '--dropout' and i + 1 < len(sys.argv):
            dropout = float(sys.argv[i + 1])
        if arg == '--l2' and i + 1 < len(sys.argv):
            l2_reg = float(sys.argv[i + 1])

    with open('./data/processed/stats.txt', 'r') as f:
        stats = dict(line.strip().split('=') for line in f)
    vocab_size = int(stats['vocab_size'])
    maxlen     = int(stats['maxlen'])
    n_features = int(stats['n_features'])

    model = build_model(vocab_size, maxlen, n_features, embedding_dim, lstm_units, dropout, l2_reg)
    model.summary()
    model.save('./data/processed/model.keras')

    print(f"\nParametres         :")
    print(f"  vocab_size     : {vocab_size}")
    print(f"  maxlen         : {maxlen}")
    print(f"  n_features     : {n_features}")
    print(f"  embedding_dim  : {embedding_dim}")
    print(f"  lstm_units     : {lstm_units}")
    print(f"  dropout        : {dropout}")
    print(f"  l2_reg         : {l2_reg}")
    print(f"\nModele sauvegarde  : ./data/processed/model.keras")


if __name__ == "__main__":
    main()