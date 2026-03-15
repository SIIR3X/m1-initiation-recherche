"""
Grid search over RNN hyperparameters.

Arguments:
    --x_train       Path to X_train.npy (default: data/processed/X_train.npy)
    --y_train       Path to y_train.npy (default: data/processed/y_train.npy)
    --x_val         Path to X_val.npy (default: data/processed/X_val.npy)
    --y_val         Path to y_val.npy (default: data/processed/y_val.npy)
    --stats         Path to stats.txt (default: data/processed/stats.txt)
    --output_csv    Path to save results (default: data/processed/grid_search_results.csv)
    --output_model  Path to save best model (default: data/processed/model_best.keras)
    --epochs        Max epochs per combination (default: 30)
    --batch_size    Batch size (default: 32)
    --seed          Random seed (default: 42)
"""

import argparse
import itertools
import os
import random
import sys
from collections import Counter

import numpy as np
import pandas as pd
import tensorflow as tf
from imblearn.over_sampling import RandomOverSampler

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.model.rnn import build_model


PARAM_GRID = {
    'embedding_dim': [32, 64],
    'rnn_units':     [32, 64],
    'dropout':       [0.3, 0.4, 0.5],
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument('--x_train', default='data/processed/X_train.npy')
    parser.add_argument('--y_train', default='data/processed/y_train.npy')
    parser.add_argument('--x_val', default='data/processed/X_val.npy')
    parser.add_argument('--y_val', default='data/processed/y_val.npy')
    parser.add_argument('--stats', default='data/processed/stats.txt')
    parser.add_argument('--output_csv', default='data/processed/grid_search_results.csv')
    parser.add_argument('--output_model', default='data/processed/model_best.keras')
    parser.add_argument('--epochs', type=int, default=30)
    parser.add_argument('--batch_size', type=int, default=32)
    parser.add_argument('--seed', type=int, default=42)
    return parser.parse_args()


def set_reproducible_seed(seed: int) -> None:
    os.environ['PYTHONHASHSEED'] = str(seed)
    random.seed(seed)
    np.random.seed(seed)
    tf.keras.utils.set_random_seed(seed)


def main() -> None:
    args = parse_args()
    set_reproducible_seed(args.seed)

    X_train = np.load(args.x_train)
    y_train = np.load(args.y_train)
    X_val = np.load(args.x_val)
    y_val = np.load(args.y_val)

    with open(args.stats) as f:
        stats = dict(line.strip().split('=') for line in f)
    vocab_size = int(stats['vocab_size'])
    maxlen = int(stats['maxlen'])

    ros = RandomOverSampler(random_state=args.seed)
    X_train_balanced, y_train_balanced = ros.fit_resample(X_train, y_train)

    print(f"Train: {len(X_train_balanced)} | Val: {len(X_val)}")
    print(f"Original train distribution: {Counter(y_train)}")
    print(f"Distribution after oversampling: {Counter(y_train_balanced)}")

    keys = list(PARAM_GRID.keys())
    combinations = list(itertools.product(*PARAM_GRID.values()))
    total = len(combinations)
    print(f"Combinations to test: {total}\n")

    callbacks = [
        tf.keras.callbacks.EarlyStopping(monitor='val_loss', patience=5, restore_best_weights=True),
        tf.keras.callbacks.ReduceLROnPlateau(monitor='val_loss', factor=0.5, patience=3, min_lr=1e-5),
    ]

    results = []
    best_metrics = None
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
            X_train_balanced, y_train_balanced,
            epochs=args.epochs,
            batch_size=args.batch_size,
            validation_data=(X_val, y_val),
            callbacks=callbacks,
            verbose=0,
        )

        val_acc = max(history.history['val_accuracy'])
        val_loss = min(history.history['val_loss'])
        epochs_done = len(history.history['val_loss'])

        print(f"val_acc={val_acc:.4f}  val_loss={val_loss:.4f}  epochs={epochs_done}")
        current_metrics = (val_acc, -val_loss)
        results.append({**params, 'val_accuracy': val_acc, 'val_loss': val_loss, 'epochs': epochs_done})

        if best_metrics is None or current_metrics > best_metrics:
            best_metrics = current_metrics
            best_model = model
            best_params = params

    df_results = pd.DataFrame(results).sort_values(['val_accuracy', 'val_loss'], ascending=[False, True])
    df_results.to_csv(args.output_csv, index=False)

    if best_model is None:
        raise RuntimeError("No model was trained.")

    print(f"\nBest params: {best_params}")
    print(f"Best val_acc: {best_metrics[0]:.4f}")
    print(f"\nTop 5:")
    print(df_results.head(5).to_string(index=False))

    best_model.save(args.output_model)
    print(f"\nBest model saved: {args.output_model}")
    print(f"Results saved: {args.output_csv}")


if __name__ == '__main__':
    main()
