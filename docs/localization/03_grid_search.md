# 03 - Entrainement du localisateur (modele 2, localisation)

## But
Cette etape entraine le modele M2 et garde le meilleur selon la robustesse sur
`data/samples/TestFunctions.java`, puis selon la validation interne.

Le script garde son nom `grid_search`, mais il sert surtout a tester quelques
configurations proches et a sauvegarder le meilleur modele ligne par ligne.

## Entree
- `X_train_lines.npy`, `y_train_lines.npy`
- `X_val_lines.npy`, `y_val_lines.npy`
- `tokenizer_lines.pkl`
- `stats_lines.txt`

## Architecture
Chaque configuration suit la meme structure :
1. `Embedding(mask_zero=True)`
2. `LSTM`
3. `Dropout`
4. `Dense(1, sigmoid)`

La sortie est une probabilite qu une ligne soit ciblee.

## Ce que fait le script
1. Charger `train` et `val`.
2. Lire `vocab_size` et `maxlen`.
3. Reequilibrer `train` avec `RandomOverSampler`.
4. Entrainer chaque configuration avec `EarlyStopping`.
5. Evaluer chaque modele sur `TestFunctions.java`.
6. Garder le meilleur selon :
   - `robust_exact_match`
   - puis `val_accuracy`
   - puis `val_loss`

## Grille par defaut
Avec `make localization-train`, le script teste :
- `cell_type=lstm`
- `epochs=12`
- `batch_size=2048`
- `embedding_dim` dans `64, 96`
- `rnn_units` cales sur `embedding_dim`
- `dropout` dans `0.2, 0.3`

## Pourquoi la robustesse passe en premier
Le projet ne vise pas un simple score de classification.
On veut retrouver exactement la liste de lignes sur des patterns reels :
- alias
- `PreparedStatement` tainted
- `StringBuilder`
- SQL multi ligne
- flux mixes safe puis unsafe

## Fichiers produits
| Fichier | Description |
|---|---|
| `model_lines_best.keras` | meilleur modele sauvegarde |
| `grid_search_results_lines.csv` | resume des configurations testees |

## Commandes
```bash
python scripts/localization/03_grid_search.py --cell_type lstm --epochs 12 --batch_size 2048
make localization-train
```

## Modules relies
- `scripts/localization/03_grid_search.py`
- `src/model/rnn.py`
- `src/localization/preprocessing.py`
- `src/localization/postprocessing.py`
