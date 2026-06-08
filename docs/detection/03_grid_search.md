# 03 - Entrainement et grid search (modele 1, detection)

## But
Cette etape entraine plusieurs modeles recurrentiels et garde le meilleur selon
une priorite simple :
- robustesse sur `data/samples/TestFunctions_m1.java`
- puis `val_accuracy`
- puis `val_loss`

Dans la version finale, la famille retenue est `LSTM`.

## Entree
- `X_train.npy`, `y_train.npy`
- `X_val.npy`, `y_val.npy`
- `stats.txt`

## Architecture finale
Chaque modele suit cette structure :
1. `Embedding(mask_zero=True)`
2. `LSTM`
3. `Dropout`
4. `Dense(1, sigmoid)`

Le padding est masque, donc le `LSTM` ne lit pas les zeros ajoutes a droite.

## Ce que fait le script
1. Charger `train` et `val`.
2. Lire `vocab_size` et `maxlen`.
3. Reequilibrer `train` avec `RandomOverSampler`.
4. Tester la grille d hyperparametres.
5. Utiliser `EarlyStopping` et `ReduceLROnPlateau`.
6. Garder le meilleur selon la suite de robustesse, puis `val_accuracy`, puis `val_loss`.

## Grille testee
| Parametre | Valeurs |
|---|---|
| `embedding_dim` | `32`, `64` |
| `rnn_units` | `32`, `64` |
| `dropout` | `0.3`, `0.4`, `0.5` |

Cela fait `12` combinaisons.

## Choix pratiques retenus
La commande `make detection-train` lance :
- `cell_type=lstm`
- `epochs=12`
- `batch_size=2048`

Le script accepte encore `simple_rnn`, mais ce n est plus le choix de reference.

## Point important
Le score de validation interne reste utile, mais la robustesse finale est aussi
verifiee sur `data/samples/TestFunctions_m1.java`. Ce fichier contient les motifs
qui comptent vraiment pour le projet :
- SQL vulnerable avec concat, alias, format, builder, batch
- SQL safe avec `PreparedStatement`
- SQL construit sans execution
- methodes `NO_SQL`

Le script calcule donc aussi :
- `robustness_accuracy`
- la liste des methodes encore en erreur

Le modele final est choisi selon :
1. `robustness_accuracy`
2. `val_accuracy`
3. `val_loss`

## Fichiers produits
| Fichier | Description |
|---|---|
| `grid_search_results.csv` | une ligne par combinaison |
| `model_best.keras` | meilleur modele sauvegarde |

## Utilisation
```bash
python scripts/detection/03_grid_search.py --cell_type lstm --epochs 12 --batch_size 2048 --robustness_file data/samples/TestFunctions_m1.java
make detection-train
```
