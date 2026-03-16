# 04 - Evaluation du modele

## But

Ce script evalue le meilleur modele sur le split de test deja cree a l etape 02.

Il ne refait aucun split. Il charge directement :

- `X_test.npy`
- `y_test.npy`
- `model_best.keras`

## Ce que fait le script

1. Charger les donnees du split test.
2. Charger le modele Keras sauvegarde.
3. Predire une probabilite pour chaque sample.
4. Appliquer un seuil de `0.5`.
5. Calculer les metriques classiques.
6. Sauvegarder un rapport texte et une matrice de confusion.

## Metriques calculees

- `accuracy`
- `precision`
- `recall`
- `f1-score`
- `classification_report`
- `confusion_matrix`

Convention :

- `0` = safe
- `1` = vulnerable

## Lecture rapide de la matrice de confusion

- vrai negatif : safe predit safe
- faux positif : safe predit vulnerable
- faux negatif : vulnerable predit safe
- vrai positif : vulnerable predit vulnerable

Dans ce projet, les faux negatifs sont souvent les plus sensibles.

## Fichiers produits

| Fichier | Description |
|---|---|
| `evaluation_report.txt` | metriques et rapport detaille |
| `confusion_matrix.png` | image de la matrice de confusion |

## Utilisation

```bash
python scripts/04_evaluate_model.py
python scripts/04_evaluate_model.py --model data/processed/model_best.keras
```

## Parametres utiles

| Argument | Role | Defaut |
|---|---|---|
| `--x_test` | sequences du split test | `data/processed/X_test.npy` |
| `--y_test` | labels du split test | `data/processed/y_test.npy` |
| `--model` | modele a evaluer | `data/processed/model_best.keras` |
| `--output_report` | rapport texte | `data/processed/evaluation_report.txt` |
| `--output_plot` | image de confusion | `data/processed/confusion_matrix.png` |
