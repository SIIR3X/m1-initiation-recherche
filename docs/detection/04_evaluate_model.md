# 04 - Evaluation du modele (modele 1, detection)

## But
Cette etape evalue `model_best.keras` sur le split `test` cree a l etape 02.
Elle mesure la qualite interne du modele sur des exemples jamais vus pendant
l entrainement.

## Entree
- `X_test.npy`
- `y_test.npy`
- `model_best.keras`

Le script ne recree pas de split. Il reutilise exactement le split deja fige.

## Ce que fait le script
1. Charger le split `test`.
2. Charger le modele Keras.
3. Predire une probabilite pour chaque sequence.
4. Appliquer le seuil `0.5`.
5. Calculer les metriques principales.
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

## Comment lire les erreurs
- faux positif : une methode safe predite vulnerable
- faux negatif : une methode vulnerable predite safe

Dans ce projet, les deux sont importants :
- les faux negatifs ratent une faille
- les faux positifs degradent la robustesse sur les cas safe complexes

## Limite importante
Le split `test` interne ne suffit pas pour juger la robustesse finale.
Il faut aussi regarder la prediction sur `data/samples/TestFunctions_m1.java`, car
ce fichier contient des motifs plus durs :
- SQL multi ligne
- alias
- batch
- SQL construit mais non execute
- fonctions `NO_SQL`

## Fichiers produits
| Fichier | Description |
|---|---|
| `evaluation_report.txt` | rapport texte complet |
| `confusion_matrix.png` | matrice de confusion |

## Utilisation
```bash
python scripts/detection/04_evaluate_model.py --model data/processed/model_best.keras
make detection-evaluate
```
