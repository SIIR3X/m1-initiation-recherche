"""
Train and select the best model 2 localization classifier.

Arguments:
    --x_train        Path to X_train_lines.npy
    --y_train        Path to y_train_lines.npy
    --x_val          Path to X_val_lines.npy
    --y_val          Path to y_val_lines.npy
    --stats          Path to stats_lines.txt
    --tokenizer      Path to tokenizer_lines.pkl
    --output_model   Path to save the best model
    --cell_type      Recurrent cell type
    --epochs         Max epochs
    --batch_size     Batch size
"""

from __future__ import annotations

import argparse
import csv
import os
import random
import sys
from collections import Counter

os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL', '3')
os.environ.setdefault('MPLCONFIGDIR', '/tmp/matplotlib')

import numpy as np
import tensorflow as tf
from imblearn.over_sampling import RandomOverSampler

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.dataset.tokenizer import encode, load_tokenizer
from src.localization.labels import analyze_function_lines, vulnerable_function_lines
from src.localization.postprocessing import refine_predicted_lines
from src.localization.preprocessing import (
    build_function_context_tokens,
    build_line_context_text,
    should_keep_line,
    tokenize_function_source_lines,
)
from src.model.rnn import build_model
from src.parsing.java import extract_functions


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Train the localization classifier.')
    parser.add_argument('--x_train', default='data/processed/X_train_lines.npy')
    parser.add_argument('--y_train', default='data/processed/y_train_lines.npy')
    parser.add_argument('--x_val', default='data/processed/X_val_lines.npy')
    parser.add_argument('--y_val', default='data/processed/y_val_lines.npy')
    parser.add_argument('--stats', default='data/processed/stats_lines.txt')
    parser.add_argument('--tokenizer', default='data/processed/tokenizer_lines.pkl')
    parser.add_argument('--output_model', default='data/processed/model_lines_best.keras')
    parser.add_argument('--results_csv', default='data/processed/grid_search_results_lines.csv')
    parser.add_argument('--test_java', default='data/samples/TestFunctions.java')
    parser.add_argument('--cell_type', choices=['simple_rnn', 'lstm'], default='lstm')
    parser.add_argument('--epochs', type=int, default=12)
    parser.add_argument('--batch_size', type=int, default=2048)
    parser.add_argument('--embedding_dims', default='8,16,32')
    parser.add_argument('--rnn_units_grid', default='64,128')
    parser.add_argument('--dropouts', default='0.1,0.2,0.3')
    parser.add_argument('--learning_rates', default='0.001,0.0005')
    parser.add_argument('--seed', type=int, default=57)
    return parser.parse_args()


def _parse_int_grid(raw: str) -> list[int]:
    """Parse one integer grid string."""
    return [int(item.strip()) for item in raw.split(',') if item.strip()]


def _parse_float_grid(raw: str) -> list[float]:
    """Parse one float grid string."""
    return [float(item.strip()) for item in raw.split(',') if item.strip()]


def _load_stats(path: str) -> dict[str, int]:
    """Load numeric stats from the stats file."""
    with open(path, encoding='utf-8') as file_obj:
        return {key: int(value) for key, value in (line.strip().split('=') for line in file_obj if '=' in line)}


def set_reproducible_seed(seed: int) -> None:
    """Set the training seed."""
    os.environ['PYTHONHASHSEED'] = str(seed)
    random.seed(seed)
    np.random.seed(seed)
    tf.keras.utils.set_random_seed(seed)


def _predict_function_lines(
    model: tf.keras.Model,
    tokenizer,
    stats: dict[str, int],
    function: dict[str, object],
    threshold: float = 0.5,
) -> list[int]:
    """Predict vulnerable lines for one function."""
    analysis = analyze_function_lines(function)
    line_tokens = tokenize_function_source_lines(function['source'])
    function_tokens = build_function_context_tokens(function['body'])
    kept_lines: list[int] = []
    texts: list[str] = []

    for line_number, source_line in enumerate(function['source'].splitlines(), 1):
        tokens = line_tokens[line_number - 1] if line_number - 1 < len(line_tokens) else []
        if not should_keep_line(source_line, tokens):
            continue
        kept_lines.append(line_number)
        texts.append(
            build_line_context_text(
                line_tokens,
                line_number,
                radius=stats['radius'],
                function_tokens=function_tokens,
                line_tags=analysis.line_tags,
            )
        )

    if not texts:
        return []

    scores = model.predict(encode(tokenizer, texts, stats['maxlen']), verbose=0).flatten()
    predicted_lines = [line for line, score in zip(kept_lines, scores) if score >= threshold]
    return refine_predicted_lines(predicted_lines, analysis.line_tags)


def _robust_exact_match(
    model: tf.keras.Model,
    tokenizer,
    stats: dict[str, int],
    java_file: str,
) -> tuple[float, list[str]]:
    """Compute exact match on the vulnerable-only robustness suite."""
    with open(java_file, encoding='utf-8') as file_obj:
        functions = [function for function in extract_functions(file_obj.read()) if function.get('label') is True]

    if not functions:
        return 0.0, []

    correct = 0
    wrong_names: list[str] = []

    for function in functions:
        predicted = _predict_function_lines(model, tokenizer, stats, function)
        expected = vulnerable_function_lines(function)
        if predicted == expected:
            correct += 1
        else:
            wrong_names.append(function['name'])

    return correct / len(functions), wrong_names


def main() -> None:
    args = parse_args()
    set_reproducible_seed(args.seed)

    X_train = np.load(args.x_train)
    y_train = np.load(args.y_train)
    X_val = np.load(args.x_val)
    y_val = np.load(args.y_val)
    stats = _load_stats(args.stats)
    tokenizer = load_tokenizer(args.tokenizer)
    vocab_size = int(stats['vocab_size'])
    maxlen = int(stats['maxlen'])

    ros = RandomOverSampler(random_state=args.seed)
    X_train_balanced, y_train_balanced = ros.fit_resample(X_train, y_train)

    embedding_dims = _parse_int_grid(args.embedding_dims)
    unit_grid = _parse_int_grid(args.rnn_units_grid) if args.rnn_units_grid.strip() else embedding_dims
    dropouts = _parse_float_grid(args.dropouts)
    learning_rates = _parse_float_grid(args.learning_rates)

    print(f'Cell type: {args.cell_type}')
    print(f'Train: {len(X_train_balanced)} | Val: {len(X_val)}')
    print(f'Original train distribution: {Counter(y_train)}')
    print(f'Distribution after oversampling: {Counter(y_train_balanced)}')

    results: list[dict[str, object]] = []
    best_model: tf.keras.Model | None = None
    best_key: tuple[float, float, float] | None = None
    best_config: tuple[int, int, float] | None = None

    for embedding_dim in embedding_dims:
        for rnn_units in unit_grid:
            for dropout in dropouts:
                for learning_rate in learning_rates:
                    set_reproducible_seed(args.seed)
                    model = build_model(
                        vocab_size=vocab_size,
                        maxlen=maxlen,
                        embedding_dim=embedding_dim,
                        rnn_units=rnn_units,
                        dropout=dropout,
                        cell_type=args.cell_type,
                        learning_rate=learning_rate,
                    )

                    callbacks = [
                        tf.keras.callbacks.EarlyStopping(monitor='val_loss', patience=8, restore_best_weights=True),
                        tf.keras.callbacks.ReduceLROnPlateau(
                            monitor='val_loss',
                            factor=0.5,
                            patience=4,
                            min_lr=1e-5,
                        ),
                    ]

                    history = model.fit(
                        X_train_balanced,
                        y_train_balanced,
                        epochs=args.epochs,
                        batch_size=args.batch_size,
                        validation_data=(X_val, y_val),
                        callbacks=callbacks,
                        verbose=0,
                    )

                    val_acc = float(max(history.history['val_accuracy']))
                    val_loss = float(min(history.history['val_loss']))
                    epochs_done = len(history.history['val_loss'])
                    robust_acc, wrong_names = _robust_exact_match(model, tokenizer, stats, args.test_java)

                    results.append({
                        'embedding_dim': embedding_dim,
                        'rnn_units': rnn_units,
                        'dropout': dropout,
                        'learning_rate': learning_rate,
                        'epochs_done': epochs_done,
                        'val_accuracy': val_acc,
                        'val_loss': val_loss,
                        'robust_exact_match': robust_acc,
                        'wrong_functions': '|'.join(wrong_names),
                    })

                    print(
                        'Config '
                        f'emb={embedding_dim} units={rnn_units} dropout={dropout:.1f} '
                        f'lr={learning_rate} '
                        f'val_acc={val_acc:.4f} val_loss={val_loss:.4f} '
                        f'epochs={epochs_done} robust={robust_acc:.4f}'
                    )

                    key = (robust_acc, val_acc, -val_loss)
                    if best_key is None or key > best_key:
                        best_key = key
                        best_config = (embedding_dim, rnn_units, dropout, learning_rate)
                        best_model = model

    if best_model is None or best_config is None:
        raise RuntimeError('No model was trained.')

    os.makedirs(os.path.dirname(args.output_model) or '.', exist_ok=True)
    best_model.save(args.output_model)

    with open(args.results_csv, 'w', newline='', encoding='utf-8') as file_obj:
        writer = csv.DictWriter(
            file_obj,
            fieldnames=[
                'embedding_dim',
                'rnn_units',
                'dropout',
                'learning_rate',
                'epochs_done',
                'val_accuracy',
                'val_loss',
                'robust_exact_match',
                'wrong_functions',
            ],
        )
        writer.writeheader()
        writer.writerows(results)

    best_robust, best_wrong = _robust_exact_match(best_model, tokenizer, stats, args.test_java)
    print(f'Best config: emb={best_config[0]} units={best_config[1]} dropout={best_config[2]:.1f} lr={best_config[3]}')
    print(f'Best robustness exact match: {best_robust:.4f}')
    if best_wrong:
        print(f'Remaining wrong functions: {", ".join(best_wrong)}')
    print(f'Best model saved: {args.output_model}')
    print(f'Results saved: {args.results_csv}')


if __name__ == '__main__':
    main()
