"""
Usage: python scripts/train.py --train <train.csv> --val <val.csv> [options]
"""

import sys
import os
import argparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from src.training import train_model
from src.training import config


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--train', required=True)
    parser.add_argument('--val', required=True)
    parser.add_argument('--output', default=config.OUTPUT_DIR)
    parser.add_argument('--model', default=config.MODEL_NAME)
    parser.add_argument('--max-length', type=int, default=config.MAX_LENGTH)
    parser.add_argument('--batch-size', type=int, default=config.BATCH_SIZE)
    parser.add_argument('--learning-rate', type=float, default=config.LEARNING_RATE)
    parser.add_argument('--epochs', type=int, default=config.NUM_EPOCHS)
    parser.add_argument('--weight-decay', type=float, default=config.WEIGHT_DECAY)
    args = parser.parse_args()

    for f in (args.train, args.val):
        if not os.path.exists(f):
            print(f"ERREUR: {f} n'existe pas")
            sys.exit(1)

    os.makedirs(args.output, exist_ok=True)

    metrics = train_model(
        train_file=args.train,
        val_file=args.val,
        output_dir=args.output,
        model_name=args.model,
        max_length=args.max_length,
        batch_size=args.batch_size,
        learning_rate=args.learning_rate,
        num_epochs=args.epochs,
        weight_decay=args.weight_decay,
    )

    print(f"\nF1: {metrics['eval_f1']:.4f}")
    print(f"Accuracy: {metrics['eval_accuracy']:.4f}")
    print(f"Precision: {metrics['eval_precision']:.4f}")
    print(f"Recall: {metrics['eval_recall']:.4f}")


if __name__ == "__main__":
    main()
