# 05 - Prediction sur un fichier Java (modele 2, localisation)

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
Par defaut, le script lit le modele livre dans `models/localization/`
(`model.keras`, `tokenizer.pkl`, `stats.txt`). Pour tester un modele
re-entraine, passer les fichiers produits dans `data/processed/` :

| Fichier | Produit par |
|---|---|
| `model_lines_best.keras` | `03_grid_search.py` |
| `tokenizer_lines.pkl` | `02_tokenize_dataset.py` |
| `stats_lines.txt` | `02_tokenize_dataset.py` |

## Commandes
```bash
make localization-predict
make localization-predict FILE=data/samples/TestFunctions.java
python scripts/localization/05_predict.py data/samples/TestFunctions.java --only_annotated_vulnerable
```

## Modele livre
Le dossier `models/localization/` contient le modele livre et un exemple.
Le script `models/localization/run.py` (`make localization-run`) :
- lit `models/localization/input.java`
- affiche le tableau des methodes et lignes vulnerables
- ecrit un recap dans `models/localization/output.java`

Pour enchainer detection puis localisation sur un fichier, voir
`scripts/predict.py` (`make predict`).

## Modules relies
- `scripts/localization/05_predict.py`
- `src/localization/preprocessing.py`
- `src/localization/postprocessing.py`
- `src/parsing/java.py`
