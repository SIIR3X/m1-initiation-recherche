# 04 - Evaluation du modele (modele 2, localisation)

## But
Cette etape evalue `model_lines_best.keras` sur le split `test` cree a
l etape 02. Elle mesure la qualite interne du localisateur ligne par ligne.

## Entree
- `X_test_lines.npy`
- `y_test_lines.npy`
- `line_manifest.csv`
- `model_lines_best.keras`

Le script ne recree pas le split. Il reutilise exactement le test deja fige.

## Ce que fait le script
1. Charger `X_test_lines` et `y_test_lines`.
2. Charger le modele Keras.
3. Predire une probabilite pour chaque ligne.
4. Appliquer le seuil `0.5`.
5. Calculer les metriques de ligne.
6. Recomposer ensuite les fonctions du split `test`.
7. Calculer un `exact match` par fonction.

## Metriques calculees
- `Line accuracy`
- `Line precision`
- `Line recall`
- `Line F1-score`
- `Function exact match`

Le `Function exact match` est la metrique la plus dure.
Une seule ligne en trop ou manquante suffit a rendre une fonction incorrecte.

## Fichiers produits
| Fichier | Description |
|---|---|
| `evaluation_report_lines.txt` | rapport texte final |

## Limite utile a garder en tete
Le split `test` interne reste important, mais il ne suffit pas a lui seul.
La robustesse finale se verifie aussi sur `data/samples/TestFunctions.java`,
car ce fichier contient les motifs de reference du projet.

## Commandes
```bash
python scripts/localization/04_evaluate_model.py --model data/processed/model_lines_best.keras
make localization-evaluate
```

## Modules relies
- `scripts/localization/04_evaluate_model.py`
- `data/processed/line_manifest.csv`
