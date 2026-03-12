"""
Évaluation finale du meilleur modèle hybride BiLSTM + features.
Produit :
  - evaluation_report.txt
  - confusion_matrix.png

Usage: python3 006_evaluate_model.py
"""

import os
import pickle
import numpy as np
import matplotlib.pyplot as plt
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report, confusion_matrix,
    accuracy_score, f1_score, precision_score, recall_score
)
from tensorflow.keras.models import load_model

os.environ['CUDA_VISIBLE_DEVICES'] = '-1'


def main():
    X_seq  = np.load('./data/processed/X_seq.npy')
    X_feat = np.load('./data/processed/X_feat.npy')
    y      = np.load('./data/processed/y.npy')

    with open('./data/processed/stats.txt', 'r') as f:
        stats = dict(line.strip().split('=') for line in f)
    maxlen = int(stats['maxlen'])

    X_combined = np.hstack([X_seq, X_feat])
    _, X_comb_test, _, y_test = train_test_split(
        X_combined, y, test_size=0.2, random_state=42, stratify=y
    )

    X_seq_test  = X_comb_test[:, :maxlen]
    X_feat_test = X_comb_test[:, maxlen:]

    model = load_model('./data/processed/model_best.keras')

    y_prob = model.predict([X_seq_test, X_feat_test], verbose=0).flatten()
    y_pred = (y_prob >= 0.5).astype(int)

    acc       = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    recall    = recall_score(y_test, y_pred)
    f1        = f1_score(y_test, y_pred)
    cm        = confusion_matrix(y_test, y_pred)

    print("=" * 50)
    print("ÉVALUATION FINALE")
    print("=" * 50)
    print(f"Accuracy  : {acc:.4f}")
    print(f"Precision : {precision:.4f}")
    print(f"Recall    : {recall:.4f}")
    print(f"F1-score  : {f1:.4f}")
    print()
    print(classification_report(y_test, y_pred, target_names=['Sûr (0)', 'Vulnérable (1)']))

    fig, ax = plt.subplots(figsize=(6, 5))
    im = ax.imshow(cm, cmap='Blues')
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(['Prédit Sûr', 'Prédit Vulnérable'])
    ax.set_yticklabels(['Réel Sûr', 'Réel Vulnérable'])
    ax.set_title('Matrice de confusion')
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(cm[i, j]), ha='center', va='center',
                    color='white' if cm[i, j] > cm.max() / 2 else 'black',
                    fontsize=16, fontweight='bold')
    plt.colorbar(im)
    plt.tight_layout()
    plt.savefig('./data/processed/confusion_matrix.png', dpi=150)
    print("Matrice sauvegardee : ./data/processed/confusion_matrix.png")

    report = (
        f"Accuracy  : {acc:.4f}\n"
        f"Precision : {precision:.4f}\n"
        f"Recall    : {recall:.4f}\n"
        f"F1-score  : {f1:.4f}\n\n"
        f"{classification_report(y_test, y_pred, target_names=['Sûr (0)', 'Vulnérable (1)'])}"
    )
    with open('./data/processed/evaluation_report.txt', 'w') as f:
        f.write(report)
    print("Rapport sauvegarde  : ./data/processed/evaluation_report.txt")


if __name__ == "__main__":
    main()