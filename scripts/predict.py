"""
Run the two models in sequence on a Java file.

Model 1 (detection) scores every method; only the methods it flags as
vulnerable go to model 2 (localization), which returns their vulnerable lines.
Line numbers are given in the analyzed file.

Arguments:
    java_file              Path to the Java file to analyze
    --detection_dir        Folder of the detection model (default: models/detection)
    --localization_dir     Folder of the localization model (default: models/localization)
    --threshold F          Detection threshold (default: 0.5)
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL', '3')
os.environ.setdefault('MPLCONFIGDIR', '/tmp/matplotlib')

import tensorflow as tf

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, os.fspath(ROOT_DIR))

from src.dataset.tokenizer import encode, load_tokenizer
from src.localization.inference import load_stats, predict_function_lines
from src.parsing.java import extract_functions
from src.preprocessing.code import preprocess


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Detect, then localize, SQL injections in a Java file.')
    parser.add_argument('java_file', type=Path)
    parser.add_argument('--detection_dir', type=Path, default=ROOT_DIR / 'models' / 'detection')
    parser.add_argument('--localization_dir', type=Path, default=ROOT_DIR / 'models' / 'localization')
    parser.add_argument('--threshold', type=float, default=0.5)
    return parser.parse_args()


def _load(model_dir: Path):
    """Load the model, tokenizer and stats stored in one model folder."""
    return (
        tf.keras.models.load_model(model_dir / 'model.keras'),
        load_tokenizer(model_dir / 'tokenizer.pkl'),
        load_stats(model_dir / 'stats.txt'),
    )


def main() -> None:
    args = parse_args()
    functions = extract_functions(args.java_file.read_text(encoding='utf-8'))
    pairs = [(function, preprocess(function['body'])) for function in functions]
    pairs = [(function, text) for function, text in pairs if text]
    if not pairs:
        print('No function found.')
        return

    detector, detection_tokenizer, detection_stats = _load(args.detection_dir)
    localizer, localization_tokenizer, localization_stats = _load(args.localization_dir)

    texts = [text for _, text in pairs]
    scores = detector.predict(encode(detection_tokenizer, texts, detection_stats['maxlen']), verbose=0).flatten()

    name_width = max(max(len(function['name']) for function, _ in pairs), len('Function'))
    header = f"{'Function':<{name_width}}  {'Vulnerable %':>12}  {'Verdict':<10}  Lines"
    print()
    print(header)
    print('-' * len(header))

    flagged = 0
    for (function, _), score in zip(pairs, scores):
        if score < args.threshold:
            print(f"{function['name']:<{name_width}}  {score * 100:>11.1f}%  {'SAFE':<10}")
            continue
        flagged += 1
        relative = predict_function_lines(localizer, localization_tokenizer, localization_stats, function)
        lines = [function['start_line'] + line - 1 for line in relative]
        print(f"{function['name']:<{name_width}}  {score * 100:>11.1f}%  {'VULNERABLE':<10}  {lines}")

    print()
    print(f'{flagged} of {len(pairs)} methods flagged as vulnerable.')


if __name__ == '__main__':
    main()
