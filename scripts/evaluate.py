"""
Usage:
    python scripts/evaluate.py --model <model_dir> --test <test.csv>
    python scripts/evaluate.py --model <model_dir> --code "<code snippet>"
    python scripts/evaluate.py --model <model_dir> --file <snippet.java>
"""

import sys
import os
import argparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.training.evaluator import load_model, predict, evaluate_on_test_set


def _predict_and_print(code, model_dir):
    tokenizer, model, device = load_model(model_dir)
    result = predict(code, tokenizer, model, device)
    status = 'VULNERABLE' if result['prediction'] == 1 else 'SECURISE'
    print(f"\n{status} (confidence: {result['confidence']:.2%})")
    if result['vulnerable_line']:
        print(f"Ligne: {result['vulnerable_line']}")
    if result['fix_suggestion']:
        print(f"Fix:   {result['fix_suggestion']}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--model', required=True)
    parser.add_argument('--test', default=None)
    parser.add_argument('--code', default=None)
    parser.add_argument('--file', default=None)
    args = parser.parse_args()

    if not any([args.test, args.code, args.file]):
        print("ERREUR: Specifier --test, --code ou --file")
        sys.exit(1)

    if args.test:
        if not os.path.exists(args.test):
            print(f"ERREUR: {args.test} n'existe pas")
            sys.exit(1)
        evaluate_on_test_set(args.model, args.test)

    elif args.file:
        if not os.path.exists(args.file):
            print(f"ERREUR: {args.file} n'existe pas")
            sys.exit(1)
        with open(args.file, 'r', encoding='utf-8') as f:
            code = f.read()
        _predict_and_print(code, args.model)

    elif args.code:
        _predict_and_print(args.code, args.model)


if __name__ == "__main__":
    main()
