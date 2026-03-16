# 05 - Prediction sur un fichier Java

## But
Cette etape applique le modele entraine a un fichier Java complet. Le script
passe methode par methode, reutilise le meme preprocessing que pendant
l entrainement, puis affiche un tableau lisible.

## Chaine de prediction
1. Lire le fichier Java.
2. Extraire toutes les methodes avec `extract_functions(...)`.
3. Appliquer `preprocess(...)` a chaque corps.
4. Encoder avec `tokenizer.pkl`.
5. Predire avec `model_best.keras`.
6. Afficher le score vulnerable et le score safe.

## Point important de la version finale
Le script ne filtre plus seulement les methodes SQL. Il analyse aussi les
methodes sans SQL, qui sont converties en profils `NO_SQL`. Cela permet
d afficher et de classer comme `SAFE` des fonctions comme :
- `buildNonSqlTemplate(...)`
- `computeRetryWindow(...)`

L option `--include_sql_without_sink` est conservee pour compatibilite, mais le
script examine maintenant toutes les methodes extraites.

## Lecture des scores
- score proche de `1` : vulnerable
- score proche de `0` : safe
- seuil de decision : `0.5`

## Annotations reconnues
Si le fichier contient `// @safe` ou `// @vulnerable`, le script affiche aussi :
- la verite terrain
- `OK` ou `WRONG`
- une accuracy finale

## Exemples de sorties attendues
- concat SQL executee : vulnerable
- `PreparedStatement` avec `setXxx(...)` : safe
- SQL construit mais jamais execute : safe
- methode sans SQL : safe via `NO_SQL`

## Fichiers requis
| Fichier | Produit par |
|---|---|
| `model_best.keras` | `03_grid_search.py` ou selection finale |
| `tokenizer.pkl` | `02_tokenize_dataset.py` |
| `stats.txt` | `02_tokenize_dataset.py` |

## Utilisation
```bash
make predict
make predict FILE=data/samples/TestFunctions.java
python scripts/05_predict.py data/samples/TestFunctions.java
```

## Ce qu il faut verifier
Quand on teste un nouveau modele, il faut regarder en priorite :
1. les fonctions `NO_SQL`
2. les fonctions safe avec SQL construit mais non execute
3. les fonctions vulnerable avec alias, format, builder ou batch
