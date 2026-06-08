# 05 - Prediction sur un fichier Java (modele 1, detection)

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
Par defaut, le script lit le modele livre dans `models/detection/`
(`model.keras`, `tokenizer.pkl`, `stats.txt`). Pour tester un modele
re-entraine, passer les fichiers produits dans `data/processed/` :

| Fichier | Produit par |
|---|---|
| `model_best.keras` | `03_grid_search.py` |
| `tokenizer.pkl` | `02_tokenize_dataset.py` |
| `stats.txt` | `02_tokenize_dataset.py` |

## Utilisation
```bash
make detection-predict
make detection-predict FILE=data/samples/TestFunctions_m1.java
python scripts/detection/05_predict.py data/samples/TestFunctions_m1.java
python scripts/detection/05_predict.py data/samples/TestFunctions_m1.java --model data/processed/model_best.keras --tokenizer data/processed/tokenizer.pkl --stats data/processed/stats.txt
```

## Ce qu il faut verifier
Quand on teste un nouveau modele, il faut regarder en priorite :
1. les fonctions `NO_SQL`
2. les fonctions safe avec SQL construit mais non execute
3. les fonctions vulnerable avec alias, format, builder ou batch
