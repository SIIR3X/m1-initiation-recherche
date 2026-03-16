# 03 - Entrainement et grid search

## But

Ce script entraine plusieurs versions du modele RNN et choisit la meilleure sur
le split de validation.

Il lit directement les fichiers produits par l etape 02 :

- `X_train.npy`, `y_train.npy`
- `X_val.npy`, `y_val.npy`
- `stats.txt`

## Architecture testee

Chaque modele suit la meme structure :

1. `Embedding`
2. `SimpleRNN`
3. `Dropout`
4. `Dense(1, sigmoid)`

Le modele prend en entree une petite sequence de tokens structurels et renvoie
une probabilite de vulnerabilite.

## Ce que fait le script

1. Charger train, validation et metadonnees.
2. Lire `vocab_size` et `maxlen` depuis `stats.txt`.
3. Reequilibrer le train avec `RandomOverSampler`.
4. Tester toutes les combinaisons de la grille.
5. Entraîner chaque modele avec `EarlyStopping` et `ReduceLROnPlateau`.
6. Garder le meilleur selon `val_accuracy`, puis `val_loss`.

## Grille testee

| Parametre | Valeurs |
|---|---|
| `embedding_dim` | `32`, `64` |
| `rnn_units` | `32`, `64` |
| `dropout` | `0.3`, `0.4`, `0.5` |

Soit `12` combinaisons.

## Fichiers produits

| Fichier | Description |
|---|---|
| `grid_search_results.csv` | une ligne par combinaison |
| `model_best.keras` | meilleur modele sur validation |

## Utilisation

```bash
python scripts/03_grid_search.py
python scripts/03_grid_search.py --epochs 20 --batch_size 64
```

## Parametres utiles

| Argument | Role | Defaut |
|---|---|---|
| `--epochs` | nombre max d epochs | `30` |
| `--batch_size` | taille de batch | `32` |
| `--seed` | seed globale | `42` |
| `--output_csv` | resultats du grid search | `data/processed/grid_search_results.csv` |
| `--output_model` | modele retenu | `data/processed/model_best.keras` |

## Modules relies

- `scripts/03_grid_search.py`
- `src/model/rnn.py`
