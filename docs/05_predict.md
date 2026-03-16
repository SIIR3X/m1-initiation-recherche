# 05 - Prediction sur un fichier Java

## But

Ce script analyse un fichier Java methode par methode avec le modele entraine.
Il reutilise la meme chaine que pendant l entrainement :
1. extraction des methodes
2. preprocessing structurel
3. tokenisation deterministe
4. padding
5. prediction

## Ce que fait le script

1. Lire le fichier Java.
2. Extraire ses methodes.
3. Garder les methodes SQL.
4. Convertir chaque corps en tokens structurels.
5. Encoder avec `tokenizer.pkl`.
6. Predire avec `model_best.keras`.
7. Afficher un tableau lisible.

## Filtrage des methodes

- par defaut, on garde les methodes avec SQL et sink d execution
- avec `--include_sql_without_sink`, on garde aussi les methodes qui contiennent
  du texte SQL sans `execute...(...)`
Ce second mode est utile pour les cas `NO_SQL_EXEC`.

## Lecture des scores

- score proche de `1` : vulnerable
- score proche de `0` : safe
- seuil de decision : `0.5`

## Annotations optionnelles

Le script reconnait :

- `// @safe`
- `// @vulnerable`
Si ces annotations sont presentes, il affiche aussi :

- la verite terrain
- le statut `OK` ou `WRONG`
- une accuracy finale

## Exemple de patterns

- `SQL_STRING_TAINTED EXEC_TAINTED` : tres probablement vulnerable
- `SQL_STRING_SAFE PREPARE_SAFE BIND_PARAM EXEC_SAFE` : tres probablement safe
- `SQL_STRING_TAINTED NO_SQL_EXEC` : safe dans cette pipeline

## Fichiers requis

| Fichier | Produit par |
|---|---|
| `model_best.keras` | `03_grid_search.py` |
| `tokenizer.pkl` | `02_tokenize_dataset.py` |
| `stats.txt` | `02_tokenize_dataset.py` |

## Utilisation

```bash
make predict
make predict FILE=chemin/vers/fichier.java
python scripts/05_predict.py chemin/vers/fichier.java
python scripts/05_predict.py chemin/vers/fichier.java --include_sql_without_sink
```
## Modules relies

- `scripts/05_predict.py`
- `src/parsing/java.py`
- `src/preprocessing/code.py`
- `src/dataset/tokenizer.py`
