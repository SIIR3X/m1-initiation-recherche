"""
Evaluate the best model on the held-out test set.

Arguments:
    --x_test         Path to X_test.npy (default: data/processed/X_test.npy)
    --y_test         Path to y_test.npy (default: data/processed/y_test.npy)
    --model          Path to the best model (default: data/processed/model_best.keras)
    --output_report  Path to save the text report (default: data/processed/evaluation_report.txt)
    --output_plot    Path to save the confusion matrix (default: data/processed/confusion_matrix.png)
"""

import argparse
import os
import sys

import matplotlib.pyplot as plt
import numpy as np
import tensorflow as tf
from sklearn.metrics import (accuracy_score, classification_report,
                             confusion_matrix, f1_score, precision_score,
                             recall_score)

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..'))


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    parser.add_argument('--x_test', default='data/processed/X_test.npy')
    parser.add_argument('--y_test', default='data/processed/y_test.npy')
    parser.add_argument('--model', default='data/processed/model_best.keras')
    parser.add_argument('--output_report', default='data/processed/evaluation_report.txt')
    parser.add_argument('--output_plot', default='data/processed/confusion_matrix.png')
    return parser.parse_args()


def plot_confusion_matrix(cm: np.ndarray, output_path: str) -> None:
    fig, ax = plt.subplots(figsize=(6, 5))
    im = ax.imshow(cm, cmap='Blues')
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(['Predicted Safe', 'Predicted Vulnerable'])
    ax.set_yticklabels(['Actual Safe', 'Actual Vulnerable'])
    ax.set_title('Confusion Matrix')
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(cm[i, j]), ha='center', va='center',
                    color='white' if cm[i, j] > cm.max() / 2 else 'black',
                    fontsize=16, fontweight='bold')
    plt.colorbar(im)
    plt.tight_layout()
    plt.savefig(output_path, dpi=150)
    plt.close()


def main() -> None:
    args = parse_args()

    X_test = np.load(args.x_test)
    y_test = np.load(args.y_test)

    model = tf.keras.models.load_model(args.model)
    y_prob = model.predict(X_test, verbose=0).flatten()
    y_pred = (y_prob >= 0.5).astype(int)

    acc = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    cm = confusion_matrix(y_test, y_pred)
    report = classification_report(y_test, y_pred, target_names=['Safe (0)', 'Vulnerable (1)'])

    print(f"Accuracy:  {acc:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall:    {recall:.4f}")
    print(f"F1-score:  {f1:.4f}")
    print()
    print(report)

    plot_confusion_matrix(cm, args.output_plot)

    with open(args.output_report, 'w') as f:
        f.write(f"Accuracy:  {acc:.4f}\n")
        f.write(f"Precision: {precision:.4f}\n")
        f.write(f"Recall:    {recall:.4f}\n")
        f.write(f"F1-score:  {f1:.4f}\n\n")
        f.write(report)

    print(f"Report saved: {args.output_report}")
    print(f"Plot saved: {args.output_plot}")


if __name__ == '__main__':
    main()
