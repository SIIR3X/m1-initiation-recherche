"""
Predict vulnerable line numbers for model 2.

Arguments:
    java_file        Path to the Java file to analyze
    --model          Path to the trained line model
    --tokenizer      Path to the line tokenizer
    --stats          Path to stats_lines.txt
"""

from __future__ import annotations

import argparse
import os
import sys

os.environ.setdefault('TF_CPP_MIN_LOG_LEVEL', '3')
os.environ.setdefault('MPLCONFIGDIR', '/tmp/matplotlib')

import tensorflow as tf

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.dataset.tokenizer import encode, load_tokenizer
from src.localization.labels import analyze_function_lines, vulnerable_function_lines
from src.localization.postprocessing import refine_predicted_lines
from src.localization.preprocessing import (
    build_line_context_text,
    build_function_context_tokens,
    should_keep_line,
    tokenize_function_source_lines,
)
from src.parsing.java import extract_functions


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description='Predict vulnerable lines for model 2.')
    parser.add_argument('java_file', help='Path to the Java file to analyze')
    parser.add_argument('--model', default='data/processed/model_lines_best.keras')
    parser.add_argument('--tokenizer', default='data/processed/tokenizer_lines.pkl')
    parser.add_argument('--stats', default='data/processed/stats_lines.txt')
    parser.add_argument('--threshold', type=float, default=0.5)
    parser.add_argument('--only_annotated_vulnerable', action='store_true')
    return parser.parse_args()


def _load_stats(path: str) -> dict[str, int]:
    with open(path, encoding='utf-8') as file_obj:
        return {key: int(value) for key, value in (line.strip().split('=') for line in file_obj if '=' in line)}


def main() -> None:
    args = parse_args()

    with open(args.java_file, encoding='utf-8') as file_obj:
        source = file_obj.read()

    functions = extract_functions(source)
    if args.only_annotated_vulnerable:
        functions = [function for function in functions if function.get('label') is True]

    if not functions:
        print('No functions found.')
        return

    stats = _load_stats(args.stats)
    tokenizer = load_tokenizer(args.tokenizer)
    model = tf.keras.models.load_model(args.model)

    has_labels = any('label' in function for function in functions)
    col_name = max(max(len(function['name']) for function in functions), len('Function'))

    if has_labels:
        header = (
            f"{'Function':<{col_name}}  "
            f"{'Predicted lines':<20}  "
            f"{'Expected lines':<20}  "
            f"Status"
        )
    else:
        header = f"{'Function':<{col_name}}  Predicted lines"

    print()
    print(header)
    print('-' * len(header))

    correct = 0
    total = 0

    for function in functions:
        analysis = analyze_function_lines(function)
        line_tokens = tokenize_function_source_lines(function['source'])
        function_tokens = build_function_context_tokens(function['body'])
        source_lines = function['source'].splitlines()
        kept_lines = []
        texts = []

        for line_number, source_line in enumerate(source_lines, 1):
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

        if texts:
            scores = model.predict(encode(tokenizer, texts, stats['maxlen']), verbose=0).flatten()
            predicted_lines = [line for line, score in zip(kept_lines, scores) if score >= args.threshold]
        else:
            predicted_lines = []

        predicted_lines = refine_predicted_lines(predicted_lines, analysis.line_tags)

        if has_labels and 'label' in function:
            expected_lines = vulnerable_function_lines(function) if function['label'] else []
            status = 'OK' if predicted_lines == expected_lines else 'WRONG'
            total += 1
            correct += int(status == 'OK')
            print(
                f"{function['name']:<{col_name}}  "
                f"{str(predicted_lines):<20}  "
                f"{str(expected_lines):<20}  "
                f"{status}"
            )
        else:
            print(f"{function['name']:<{col_name}}  {predicted_lines}")

    print()
    if total:
        print(f'Exact match on labeled functions: {correct}/{total} ({100 * correct / total:.1f}%)')


if __name__ == '__main__':
    main()
