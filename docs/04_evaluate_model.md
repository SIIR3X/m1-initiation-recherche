# 04 - Evaluation du modèle

## Ce que fait ce script

Ce script évalue le meilleur modèle trouvé par `03_grid_search.py` sur le jeu de test. Il produit un rapport de métriques et une matrice de confusion.

## Etapes principales

- **Charger les données** : charge `X_seq.npy` et `y.npy`.

- **Isoler le jeu de test** : le même split que dans `03_grid_search.py` est reproduit (même `random_state=42`, même proportion 80/20). Cela garantit que le modèle est évalué sur des données qu'il n'a jamais vues pendant l'entraînement.

- **Prédire** : le modèle produit une probabilité entre 0 et 1 pour chaque exemple. Un seuil de 0.5 est appliqué pour obtenir la classe prédite (0 = sûr, 1 = vulnérable).

- **Calculer les métriques** :
  - **Accuracy** : proportion de prédictions correctes.
  - **Precision** : parmi les cas prédits vulnérables, combien le sont vraiment.
  - **Recall** : parmi les cas réellement vulnérables, combien ont été détectés.
  - **F1-score** : moyenne harmonique de la precision et du recall. C'est la métrique la plus importante sur un dataset déséquilibré.

- **Matrice de confusion** : tableau 2x2 qui montre les vrais positifs, faux positifs, vrais négatifs et faux négatifs. Sauvegardée en PNG.

- **Sauvegarder le rapport** : les métriques et le classification report complet sont écrits dans un fichier texte.

## Utilisation

```bash
python 04_evaluate_model.py
python 04_evaluate_model.py --model data/processed/model_best.keras
```

## Fichiers produits

| Fichier | Description |
|---|---|
| `evaluation_report.txt` | Métriques et classification report complet |
| `confusion_matrix.png` | Matrice de confusion visualisée |

## Modules utilisés

- `sklearn.metrics` : accuracy, precision, recall, F1, matrice de confusion
- `sklearn.model_selection` : reproduction du split train/test
- `matplotlib` : visualisation de la matrice de confusion
