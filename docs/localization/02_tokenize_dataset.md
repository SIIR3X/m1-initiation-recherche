# 02 - Tokenisation du dataset (modele 2, localisation)

## But
Cette etape transforme chaque fonction vulnerable en plusieurs exemples ligne
par ligne. Le modele ne lit donc pas une fonction comme un bloc unique.
Il lit une ligne ciblee avec une petite fenetre de contexte autour.

## Principe
Pour chaque ligne gardee :
1. normaliser lexicalement le code Java
2. ajouter les lignes voisines avec `radius=2`
3. ajouter des tags de ligne calcules par le labeler
4. ajouter un petit resume structurel de toute la fonction

Le texte final a la forme :
`METHOD_START ... TARGET_LINE ... FUNCTION_CONTEXT ... METHOD_END`

## Table des tokens importants
| Token ou famille | Sens |
|---|---|
| `METHOD_START`, `METHOD_END` | bornes de sequence |
| `PREV_LINE`, `TARGET_LINE`, `NEXT_LINE`, `EMPTY_LINE` | position de la ligne dans la fenetre |
| `SQL_LIT`, `STR_LIT`, `NUM_LIT`, `CHAR_LIT` | litteraux normalises |
| `VAR_1`, `VAR_2`, ... | variables locales |
| `EXT_1`, `EXT_2`, ... | parametres ou variables externes |
| `prepareStatement`, `createStatement` | creation JDBC |
| `executeQuery`, `executeUpdate`, `execute`, `executeBatch` | sinks JDBC |
| `SET_PARAM`, `addBatch`, `StringBuilder`, `append`, `format`, `toString` | operations importantes |
| `LINE_HAS_SQL`, `LINE_HAS_PREPARE`, `LINE_HAS_EXEC`, `LINE_HAS_BATCH` | signaux simples de la ligne |
| `LINE_HAS_BIND`, `LINE_HAS_FORMAT`, `LINE_HAS_BUILDER`, `LINE_HAS_DYNAMIC_SQL` | resume local de la ligne |
| `LINE_SQL_ASSIGN`, `LINE_SQL_TAINTED`, `LINE_SQL_SAFE` | type d affectation SQL |
| `LINE_SQL_FROM_SQL_REF` | la ligne SQL reutilise une SQL precedente |
| `LINE_ALIAS_ASSIGN`, `LINE_TERNARY_ALIAS` | propagation par alias |
| `LINE_SQL_ASSIGN_START`, `LINE_SQL_CONTINUATION` | affectation SQL multi ligne |
| `LINE_BUILDER_DECL`, `LINE_BUILDER_APPEND`, `LINE_BUILDER_TAINTED` | suivi d un `StringBuilder` |
| `LINE_PREPARE`, `LINE_PREPARE_TAINTED`, `LINE_PREPARE_SAFE` | creation d un `PreparedStatement` |
| `LINE_EXEC`, `LINE_EXEC_TAINTED`, `LINE_EXEC_TAINTED_PREPARED` | execution finale |
| `FUNC_SQL_STRING_TAINTED`, `FUNC_PREPARE_TAINTED`, `FUNC_EXEC_TAINTED` | resume structurel de la fonction |

## Sorties numeriques
Le vocabulaire est appris sur `train` seulement.
Chaque texte est encode en entiers puis padde a `maxlen=256`.

## Fichiers produits
| Fichier | Description |
|---|---|
| `X_train_lines.npy`, `X_val_lines.npy`, `X_test_lines.npy` | lignes encodees |
| `y_train_lines.npy`, `y_val_lines.npy`, `y_test_lines.npy` | labels de ligne |
| `train_line_idx.npy`, `val_line_idx.npy`, `test_line_idx.npy` | index des splits |
| `tokenizer_lines.pkl` | tokenizer deterministe |
| `line_manifest.csv` | une ligne par exemple, avec split et texte |
| `stats_lines.txt` | `vocab_size`, `maxlen`, `radius`, tailles |

## Point important
Le split est groupe par fonction, pas par ligne isolee.
Cela evite de retrouver des lignes de la meme methode a la fois dans `train`
et dans `test`.

## Commandes
```bash
python scripts/localization/02_tokenize_dataset.py data/processed/localization_dataset.csv --maxlen 256 --radius 2
make localization-tokenize
```

## Modules relies
- `scripts/localization/02_tokenize_dataset.py`
- `src/localization/preprocessing.py`
- `src/localization/labels.py`
- `src/dataset/tokenizer.py`
- `src/dataset/splits.py`
