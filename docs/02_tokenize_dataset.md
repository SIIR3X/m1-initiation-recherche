# 02 - Tokenisation du dataset

## But

Ce script transforme `dataset.csv` en sequences entieres pour le RNN.
La pipeline n utilise pas le code Java brut. Elle utilise une representation
structurelle compacte du flux SQL local. La regle reste :
- vulnerable si la methode execute un SQL tainted
- safe sinon

## Etapes

1. Lire `code_snippet` et `is_vulnerable`.
2. Convertir chaque methode en tokens structurels.
3. Ignorer les snippets sans signal SQL utile.
4. Creer les splits `train`, `val`, `test`.
5. Encoder les tokens avec un vocabulaire deterministe.
6. Padder les sequences a `maxlen`.

## Table des tokens

| Token | Sens | Signal |
|---|---|---|
| `METHOD_START` | debut de sequence | borne de debut |
| `METHOD_END` | fin de sequence | borne de fin |
| `SQL_STRING_SAFE` | variable SQL locale sans concat dangereuse | SQL construit proprement |
| `SQL_STRING_TAINTED` | variable SQL locale construite par concat, format ou builder | SQL tainted |
| `PREPARE_SAFE` | `prepareStatement(...)` recoit un SQL safe | preparation sure |
| `PREPARE_TAINTED` | `prepareStatement(...)` recoit un SQL tainted | preparation a risque |
| `BIND_PARAM` | appel `setXxx(...)` | liaison de parametres |
| `BATCH_SAFE` | `addBatch(...)` ajoute un SQL safe | batch sans risque |
| `BATCH_TAINTED` | `addBatch(...)` ajoute un SQL tainted | batch a risque |
| `EXEC_SAFE` | `execute...(...)` execute un SQL safe | execution sure |
| `EXEC_TAINTED` | `execute...(...)` execute un SQL tainted | signal direct de faille |
| `EXEC_UNKNOWN` | payload execute non resolu | cas ambigu |
| `NO_SQL_EXEC` | du SQL existe mais rien n est execute | cas safe sans sink |

## Exemples de patterns

- `METHOD_START SQL_STRING_TAINTED EXEC_TAINTED METHOD_END` : vulnerable
- `METHOD_START SQL_STRING_SAFE PREPARE_SAFE BIND_PARAM EXEC_SAFE METHOD_END` : safe
- `METHOD_START SQL_STRING_TAINTED NO_SQL_EXEC METHOD_END` : safe ici

## Fichiers produits

| Fichier | Description |
|---|---|
| `X_train.npy`, `X_val.npy`, `X_test.npy` | sequences encodees |
| `y_train.npy`, `y_val.npy`, `y_test.npy` | labels |
| `train_idx.npy`, `val_idx.npy`, `test_idx.npy` | indices de split |
| `tokenizer.pkl` | vocabulaire deterministe |
| `split_manifest.csv` | split et texte preprocesse |
| `stats.txt` | `vocab_size`, `maxlen`, tailles, seed |

## Utilisation

```bash
python scripts/02_tokenize_dataset.py <dataset.csv>
python scripts/02_tokenize_dataset.py <dataset.csv> --maxlen 150 --seed 42
```
## Parametres utiles

| Argument | Role | Defaut |
|---|---|---|
| `--maxlen` | longueur apres padding | `150` |
| `--seed` | seed du split | `42` |
| `--train_size` | ratio train | `0.7` |
| `--val_size` | ratio validation | `0.1` |
| `--test_size` | ratio test | `0.2` |
