# 02 - Tokenisation du dataset

## Ce que fait ce script

Ce script prend le fichier CSV produit par `01_build_dataset.py` et transforme chaque snippet de code Java en une **séquence de nombres** que le modèle RNN peut lire. Un réseau de neurones ne comprend pas du texte directement, il a besoin de chiffres.

## Etapes principales

- **Préprocesser le code** : avant de tokeniser, le code est normalisé. Les éléments significatifs pour détecter une injection SQL sont remplacés par des tokens symboliques (voir tableau ci-dessous). Cela réduit le vocabulaire et aide le modèle à repérer les patterns importants.

- **Construire le vocabulaire** : le script parcourt tous les snippets préprocessés et attribue un identifiant entier à chaque mot unique. C'est ce qu'on appelle le **tokenizer**.

- **Convertir en séquences** : chaque snippet devient une liste d'entiers. Par exemple `["createStatement", "DOT", "executeQuery"]` devient `[42, 7, 15]`.

- **Padder les séquences** : toutes les séquences sont alignées à la même longueur (`maxlen`, par défaut 150). Les séquences trop courtes sont complétées par des zéros, les trop longues sont tronquées.

- **Sauvegarder** : les matrices et le tokenizer sont sauvegardés pour être utilisés lors de l'entraînement et de la prédiction.

## Tokens symboliques

| Token | Remplace | Signal |
|---|---|---|
| `SQL_SELECT_PARAM` | Chaîne contenant `SELECT` **et** un `?` | Requête SELECT paramétrée → safe |
| `SQL_INSERT_PARAM` | Chaîne contenant `INSERT` **et** un `?` | Requête INSERT paramétrée → safe |
| `SQL_UPDATE_PARAM` | Chaîne contenant `UPDATE` **et** un `?` | Requête UPDATE paramétrée → safe |
| `SQL_DELETE_PARAM` | Chaîne contenant `DELETE` **et** un `?` | Requête DELETE paramétrée → safe |
| `SQL_SELECT` | Chaîne contenant `SELECT` sans `?` | Requête statique ou concaténée |
| `SQL_INSERT` | Chaîne contenant `INSERT` sans `?` | Requête statique ou concaténée |
| `SQL_UPDATE` | Chaîne contenant `UPDATE` sans `?` | Requête statique ou concaténée |
| `SQL_DELETE` | Chaîne contenant `DELETE` sans `?` | Requête statique ou concaténée |
| `CONCAT` | L'opérateur `+` | Concaténation → signal de vulnérabilité |
| `STR` | Toute chaîne entre guillemets restante | Littéral de chaîne |
| `NUM` | Tout nombre littéral | `1`, `42` |
| `DOT` | Le caractère `.` | `stmt.executeQuery()` |

> **Note** : la distinction `SQL_X_PARAM` / `SQL_X` est le signal structurel clé. Elle est détectée **avant** que le `?` soit consommé par d'autres substitutions, ce qui garantit que l'information n'est pas perdue.

## Utilisation

```bash
python 02_tokenize_dataset.py <dataset.csv>
python 02_tokenize_dataset.py <dataset.csv> --maxlen 200
```

## Fichiers produits

| Fichier | Description |
|---|---|
| `X_seq.npy` | Matrice de séquences entières, forme `(n_samples, maxlen)` |
| `y.npy` | Labels, forme `(n_samples,)` |
| `tokenizer.pkl` | Le tokenizer sauvegardé, nécessaire pour la prédiction |
| `stats.txt` | Taille du vocabulaire, maxlen, nombre de samples |

## Modules utilisés

- `src/preprocessing/code.py` : normalisation symbolique du code Java
- `src/dataset/tokenizer.py` : construction du vocabulaire et encodage des séquences
