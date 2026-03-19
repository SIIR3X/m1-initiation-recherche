# 05 - Prediction sur un fichier Java

## But
Cette etape applique le modele M2 a un fichier Java complet et renvoie, pour
chaque methode, la liste des lignes vulnerables predites.

Le modele 2 n essaye pas de dire si une fonction est safe ou non.
Il sert a localiser les lignes d une faille deja supposee presente.

## Chaine de prediction
1. Lire le fichier Java.
2. Extraire les methodes avec `extract_functions(...)`.
3. Normaliser chaque methode ligne par ligne.
4. Construire la fenetre de contexte autour de chaque ligne.
5. Encoder avec `tokenizer_lines.pkl`.
6. Predire une probabilite pour chaque ligne.
7. Appliquer `refine_predicted_lines(...)` pour nettoyer quelques cas locaux.

## Sortie console
Le script affiche un tableau avec :
- le nom de la methode
- les lignes predites
- les lignes attendues si des annotations sont presentes
- `OK` ou `WRONG`

## Annotations reconnues
Si le fichier contient `// @vulnerable` ou `// @safe`, le script compare la
prediction a la verite terrain.

Dans la pratique du projet, le set de test principal est vulnerable-only.
On utilise donc souvent :
- `--only_annotated_vulnerable`

## Fichiers requis
| Fichier | Produit par |
|---|---|
| `model_lines_best.keras` | `03_grid_search.py` |
| `tokenizer_lines.pkl` | `02_tokenize_dataset.py` |
| `stats_lines.txt` | `02_tokenize_dataset.py` |

## Commandes
```bash
make predict
make predict FILE=data/samples/TestFunctions.java
python scripts/05_predict.py data/samples/TestFunctions.java --only_annotated_vulnerable
```

## Package autonome
Le dossier `model2/` embarque une version autonome de cette prediction.
Le script `model2/code/postprocess.py` :
- lit `model2/input.java`
- affiche le tableau des methodes et lignes vulnerables
- ecrit un recap dans `model2/output.java`

## Modules relies
- `scripts/05_predict.py`
- `src/localization/preprocessing.py`
- `src/localization/postprocessing.py`
- `src/parsing/java.py`
