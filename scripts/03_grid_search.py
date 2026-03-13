"""
Grid search over RNN hyperparameters.

Arguments:
    --x_seq         Path to X_seq.npy (default: data/processed/X_seq.npy)
    --y             Path to y.npy (default: data/processed/y.npy)
    --stats         Path to stats.txt (default: data/processed/stats.txt)
    --output_csv    Path to save results (default: data/processed/grid_search_results.csv)
    --output_model  Path to save best model (default: data/processed/model_best.keras)
    --epochs        Max epochs per combination (default: 30)
    --batch_size    Batch size (default: 32)
"""

import argparse
import itertools
import os
import sys
from collections import Counter

import numpy as np
import pandas as pd
import tensorflow as tf
from imblearn.over_sampling import RandomOverSampler
from sklearn.model_selection import train_test_split

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.model.rnn import build_model


PARAM_GRID = {
    'embedding_dim': [32, 64],
    'rnn_units':     [32, 64],
    'dropout':       [0.3, 0.4, 0.5],
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument('--x_seq', default='data/processed/X_seq.npy')
    parser.add_argument('--y', default='data/processed/y.npy')
    parser.add_argument('--stats', default='data/processed/stats.txt')
    parser.add_argument('--output_csv', default='data/processed/grid_search_results.csv')
    parser.add_argument('--output_model', default='data/processed/model_best.keras')
    parser.add_argument('--epochs', type=int, default=30)
    parser.add_argument('--batch_size', type=int, default=32)
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    X_seq = np.load(args.x_seq)
    y = np.load(args.y)

    with open(args.stats) as f:
        stats = dict(line.strip().split('=') for line in f)
    vocab_size = int(stats['vocab_size'])
    maxlen = int(stats['maxlen'])

    X_train, X_test, y_train, y_test = train_test_split(
        X_seq, y, test_size=0.2, random_state=42, stratify=y
    )
    ros = RandomOverSampler(random_state=42)
    X_train, y_train = ros.fit_resample(X_train, y_train)

    print(f"Train: {len(X_train)} | Test: {len(X_test)}")
    print(f"Distribution after oversampling: {Counter(y_train)}")

    keys = list(PARAM_GRID.keys())
    combinations = list(itertools.product(*PARAM_GRID.values()))
    total = len(combinations)
    print(f"Combinations to test: {total}\n")

    callbacks = [
        tf.keras.callbacks.EarlyStopping(monitor='val_loss', patience=5, restore_best_weights=True),
        tf.keras.callbacks.ReduceLROnPlateau(monitor='val_loss', factor=0.5, patience=3, min_lr=1e-5),
    ]

    results = []
    best_val_acc = 0
    best_model = None
    best_params = None

    for i, values in enumerate(combinations, 1):
        params = dict(zip(keys, values))
        print(f"[{i:2d}/{total}] {params}", end=' ... ', flush=True)

        model = build_model(
            vocab_size=vocab_size,
            maxlen=maxlen,
            embedding_dim=params['embedding_dim'],
            rnn_units=params['rnn_units'],
            dropout=params['dropout'],
        )

        history = model.fit(
            X_train, y_train,
            epochs=args.epochs,
            batch_size=args.batch_size,
            validation_data=(X_test, y_test),
            callbacks=callbacks,
            verbose=0,
        )

        val_acc = max(history.history['val_accuracy'])
        val_loss = min(history.history['val_loss'])
        epochs_done = len(history.history['val_loss'])

        print(f"val_acc={val_acc:.4f}  val_loss={val_loss:.4f}  epochs={epochs_done}")
        results.append({**params, 'val_accuracy': val_acc, 'val_loss': val_loss, 'epochs': epochs_done})

        if val_acc > best_val_acc and val_acc < 1.0:
            best_val_acc = val_acc
            best_model = model
            best_params = params

    if best_model is None:
        df_tmp = pd.DataFrame(results)
        best_row = df_tmp[df_tmp['val_accuracy'] == 1.0].sort_values('val_loss', ascending=False).iloc[0]
        best_params = best_row[keys].to_dict()
        print("Warning: all combinations reached 100% accuracy.")

    df_results = pd.DataFrame(results).sort_values('val_accuracy', ascending=False)
    df_results.to_csv(args.output_csv, index=False)

    print(f"\nBest params: {best_params}")
    print(f"Best val_acc: {best_val_acc:.4f}")
    print(f"\nTop 5:")
    print(df_results.head(5).to_string(index=False))

    if best_model:
        best_model.save(args.output_model)
    print(f"\nBest model saved: {args.output_model}")
    print(f"Results saved: {args.output_csv}")


if __name__ == '__main__':
    main()
