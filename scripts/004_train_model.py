"""
Entraîne le modèle hybride BiLSTM + features binaires.
Produit :
  - model_trained.keras
  - history.pkl

Usage: python3 004_train_model.py [--epochs 50] [--batch_size 32]
                                   [--embedding_dim 64] [--lstm_units 64]
                                   [--dropout 0.4] [--l2 0.0005]
"""

import os
import sys
import pickle
import numpy as np
from collections import Counter
from sklearn.model_selection import train_test_split
from imblearn.over_sampling import RandomOverSampler
from tensorflow.keras.models import Model
from tensorflow.keras.layers import (
    Input, Embedding, Bidirectional, LSTM,
    Dropout, Dense, Concatenate
)
from tensorflow.keras.callbacks import EarlyStopping, ReduceLROnPlateau
from tensorflow.keras.regularizers import l2


def build_model(vocab_size, maxlen, n_features, embedding_dim, lstm_units, dropout, l2_reg):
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

    feat_input = Input(shape=(n_features,), name='feat_input')
    f = Dense(32, activation='relu', kernel_regularizer=l2(l2_reg))(feat_input)
    f = Dropout(dropout)(f)

    combined = Concatenate()([x, f])
    combined = Dense(32, activation='relu', kernel_regularizer=l2(l2_reg))(combined)
    output   = Dense(1, activation='sigmoid')(combined)

    model = Model(inputs=[seq_input, feat_input], outputs=output)
    model.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
    return model


def main():
    epochs        = 50
    batch_size    = 32
    embedding_dim = 64
    lstm_units    = 64
    dropout       = 0.4
    l2_reg        = 0.0005

    for i, arg in enumerate(sys.argv):
        if arg == '--epochs' and i + 1 < len(sys.argv):
            epochs = int(sys.argv[i + 1])
        if arg == '--batch_size' and i + 1 < len(sys.argv):
            batch_size = int(sys.argv[i + 1])
        if arg == '--embedding_dim' and i + 1 < len(sys.argv):
            embedding_dim = int(sys.argv[i + 1])
        if arg == '--lstm_units' and i + 1 < len(sys.argv):
            lstm_units = int(sys.argv[i + 1])
        if arg == '--dropout' and i + 1 < len(sys.argv):
            dropout = float(sys.argv[i + 1])
        if arg == '--l2' and i + 1 < len(sys.argv):
            l2_reg = float(sys.argv[i + 1])

    # Chargement
    X_seq  = np.load('./data/processed/X_seq.npy')
    X_feat = np.load('./data/processed/X_feat.npy')
    y      = np.load('./data/processed/y.npy')

    with open('./data/processed/stats.txt', 'r') as f:
        stats = dict(line.strip().split('=') for line in f)
    vocab_size = int(stats['vocab_size'])
    maxlen     = int(stats['maxlen'])
    n_features = int(stats['n_features'])

    # Split — on combine les deux entrées pour le split
    X_combined = np.hstack([X_seq, X_feat])
    X_comb_train, X_comb_test, y_train, y_test = train_test_split(
        X_combined, y, test_size=0.2, random_state=42, stratify=y
    )

    print(f"Train : {len(X_comb_train)} exemples")
    print(f"Test  : {len(X_comb_test)} exemples")
    print(f"\nDistribution avant oversampling : {Counter(y_train)}")

    # Oversampling
    ros = RandomOverSampler(random_state=42)
    X_comb_train, y_train = ros.fit_resample(X_comb_train, y_train)
    print(f"Distribution apres oversampling  : {Counter(y_train)}")

    # Séparer les deux branches après oversampling
    X_seq_train  = X_comb_train[:, :maxlen]
    X_feat_train = X_comb_train[:, maxlen:]
    X_seq_test   = X_comb_test[:, :maxlen]
    X_feat_test  = X_comb_test[:, maxlen:]

    # Modèle
    model = build_model(vocab_size, maxlen, n_features, embedding_dim, lstm_units, dropout, l2_reg)
    model.summary()

    print(f"\nParametres         :")
    print(f"  embedding_dim  : {embedding_dim}")
    print(f"  lstm_units     : {lstm_units}")
    print(f"  dropout        : {dropout}")
    print(f"  l2_reg         : {l2_reg}")

    # Callbacks
    early_stop = EarlyStopping(monitor='val_loss', patience=7, restore_best_weights=True)
    reduce_lr  = ReduceLROnPlateau(monitor='val_loss', factor=0.5, patience=3, min_lr=1e-5)

    print(f"\nEntrainement ({epochs} epochs, batch_size={batch_size})...\n")
    history = model.fit(
        [X_seq_train, X_feat_train], y_train,
        epochs=epochs,
        batch_size=batch_size,
        validation_data=([X_seq_test, X_feat_test], y_test),
        callbacks=[early_stop, reduce_lr]
    )

    model.save('./data/processed/model_trained.keras')
    with open('./data/processed/history.pkl', 'wb') as f:
        pickle.dump(history.history, f)

    print(f"\nModele sauvegarde       : ./data/processed/model_trained.keras")
    print(f"Historique sauvegarde   : ./data/processed/history.pkl")


if __name__ == "__main__":
    main()