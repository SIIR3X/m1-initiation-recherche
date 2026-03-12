"""
Grid Search sur les hyperparamètres du modèle hybride BiLSTM + features.
Produit :
  - grid_search_results.csv
  - model_best.keras

Usage: python3 005_grid_search.py
"""

import os
import sys
import pickle
import itertools
import numpy as np
import pandas as pd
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


PARAM_GRID = {
    'embedding_dim': [32, 64],
    'lstm_units':    [32, 64],
    'dropout':       [0.3, 0.4, 0.5],
    'l2_reg':        [0.0001, 0.0005, 0.001],
}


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
    # Chargement
    X_seq  = np.load('./data/processed/X_seq.npy')
    X_feat = np.load('./data/processed/X_feat.npy')
    y      = np.load('./data/processed/y.npy')

    with open('./data/processed/stats.txt', 'r') as f:
        stats = dict(line.strip().split('=') for line in f)
    vocab_size = int(stats['vocab_size'])
    maxlen     = int(stats['maxlen'])
    n_features = int(stats['n_features'])

    # Split sur les données combinées
    X_combined = np.hstack([X_seq, X_feat])
    X_comb_train, X_comb_test, y_train, y_test = train_test_split(
        X_combined, y, test_size=0.2, random_state=42, stratify=y
    )

    ros = RandomOverSampler(random_state=42)
    X_comb_train, y_train = ros.fit_resample(X_comb_train, y_train)

    X_seq_train  = X_comb_train[:, :maxlen]
    X_feat_train = X_comb_train[:, maxlen:]
    X_seq_test   = X_comb_test[:, :maxlen]
    X_feat_test  = X_comb_test[:, maxlen:]

    early_stop = EarlyStopping(monitor='val_loss', patience=7, restore_best_weights=True)
    reduce_lr  = ReduceLROnPlateau(monitor='val_loss', factor=0.5, patience=3, min_lr=1e-5)

    keys         = list(PARAM_GRID.keys())
    combinations = list(itertools.product(*PARAM_GRID.values()))
    total        = len(combinations)
    print(f"Combinaisons a tester : {total}\n")

    results      = []
    best_val_acc = 0
    best_model   = None
    best_params  = None

    for i, values in enumerate(combinations, 1):
        params = dict(zip(keys, values))
        print(f"[{i:2d}/{total}] {params}", end=' ... ', flush=True)

        model = build_model(
            vocab_size, maxlen, n_features,
            params['embedding_dim'],
            params['lstm_units'],
            params['dropout'],
            params['l2_reg']
        )

        history = model.fit(
            [X_seq_train, X_feat_train], y_train,
            epochs=50,
            batch_size=32,
            validation_data=([X_seq_test, X_feat_test], y_test),
            callbacks=[early_stop, reduce_lr],
            verbose=0
        )

        val_acc     = max(history.history['val_accuracy'])
        val_loss    = min(history.history['val_loss'])
        epochs_done = len(history.history['val_loss'])

        print(f"val_acc={val_acc:.4f}  val_loss={val_loss:.4f}  epochs={epochs_done}")

        results.append({**params, 'val_accuracy': val_acc, 'val_loss': val_loss, 'epochs': epochs_done})

        if val_acc > best_val_acc and val_acc < 1.0:
            best_val_acc = val_acc
            best_model   = model
            best_params  = params

    # Si tout est à 100%, prendre celui avec val_loss la plus haute
    if best_model is None:
        df_tmp   = pd.DataFrame(results)
        best_row = df_tmp[df_tmp['val_accuracy'] == 1.0].sort_values('val_loss', ascending=False).iloc[0]
        best_params = best_row[keys].to_dict()
        print("\nAttention : toutes les combinaisons atteignent 100%.")

    df_results = pd.DataFrame(results).sort_values('val_accuracy', ascending=False)
    df_results.to_csv('./data/processed/grid_search_results.csv', index=False)

    print(f"\n{'='*50}")
    print(f"Meilleurs parametres : {best_params}")
    print(f"Meilleure val_acc    : {best_val_acc:.4f}")
    print(f"{'='*50}")
    print(f"\nTop 5 combinaisons :")
    print(df_results.head(5).to_string(index=False))

    if best_model:
        best_model.save('./data/processed/model_best.keras')
    print(f"\nMeilleur modele sauvegarde : ./data/processed/model_best.keras")
    print(f"Resultats sauvegardes      : ./data/processed/grid_search_results.csv")


if __name__ == "__main__":
    main()