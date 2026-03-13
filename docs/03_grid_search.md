# 03 - Grid Search

## Ce que fait ce script

Ce script est le coeur de la pipeline d'entraînement. Il construit, entraîne et compare plusieurs configurations du modèle RNN pour trouver les meilleurs hyperparamètres. Il regroupe trois étapes : la construction du modèle, l'entraînement, et la sélection automatique de la meilleure configuration.

## Etapes principales

### Construction du modèle

Pour chaque combinaison d'hyperparamètres, un nouveau modèle RNN est construit avec l'architecture suivante :

1. **Embedding** : transforme chaque token (entier) en un vecteur dense. C'est la représentation vectorielle du vocabulaire.
2. **SimpleRNN** : couche récurrente qui lit la séquence token par token et maintient un état caché.
3. **Dropout** : désactive aléatoirement des neurones pendant l'entraînement pour éviter le sur-apprentissage.
4. **Dense(1, sigmoid)** : couche de sortie, produit une probabilité entre 0 et 1.

Le modèle est compilé avec l'optimiseur `adam` et la fonction de perte `binary_crossentropy`.

### Préparation des données

- **Split train/test** : 80% pour l'entraînement, 20% pour le test (stratifié).
- **Oversampling** : un `RandomOverSampler` est appliqué sur le jeu d'entraînement pour garantir l'équilibre des classes, même si le dataset a déjà été construit avec un ratio cible via `--safe_pct`.

### Entraînement

Chaque modèle est entraîné avec deux callbacks :
- `EarlyStopping(patience=5)` : arrête si la val_loss ne s'améliore plus, restaure les meilleurs poids.
- `ReduceLROnPlateau(patience=3)` : réduit le learning rate si la val_loss stagne.

### Sélection du meilleur modèle

La combinaison avec la meilleure `val_accuracy` (strictement inférieure à 100%) est retenue. Si toutes atteignent 100%, on prend celle avec la `val_loss` la plus élevée (la moins sur-apprise).

## Grille de paramètres

| Paramètre | Valeurs testées |
|---|---|
| `embedding_dim` | 32, 64 |
| `rnn_units` | 32, 64 |
| `dropout` | 0.3, 0.4, 0.5 |

Soit **12 combinaisons** au total.

## Utilisation

```bash
python 03_grid_search.py
python 03_grid_search.py --epochs 20 --batch_size 64
```

## Fichiers produits

| Fichier | Description |
|---|---|
| `grid_search_results.csv` | Résultats de toutes les combinaisons triés par val_accuracy |
| `model_best.keras` | Le modèle avec les meilleurs hyperparamètres, prêt à être évalué |

## Modules utilisés

- `src/model/rnn.py` : construction et compilation du modèle RNN
- `sklearn.model_selection` : split train/test stratifié
- `imblearn.over_sampling` : rééquilibrage des classes
