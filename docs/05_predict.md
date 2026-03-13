# 05 - Prédiction

## Ce que fait ce script

Ce script prend un fichier Java en entrée et prédit si chacune de ses fonctions contient une injection SQL. C'est le point d'entrée final de la pipeline, celui qu'on utilise en pratique pour analyser du code.

## Etapes principales

- **Extraire les fonctions** : le script lit le fichier Java et extrait toutes les méthodes qui contiennent du code SQL (présence d'un mot-clé SQL et d'un appel `execute`). Les fonctions sans SQL sont ignorées.

- **Préprocesser** : chaque corps de fonction est normalisé avec les mêmes tokens symboliques que lors de l'entraînement (`SQL_SELECT_PARAM`, `SQL_SELECT`, `CONCAT`, etc.). C'est indispensable pour que le modèle reconnaisse les patterns.

- **Tokeniser et padder** : le texte normalisé est converti en séquence d'entiers avec le tokenizer sauvegardé lors de l'étape `02_tokenize_dataset.py`, puis aligné à la même longueur (`maxlen`).

- **Prédire** : le modèle produit un score entre 0 et 1 pour chaque fonction. Un score supérieur ou égal à 0.5 est considéré comme vulnérable.

- **Afficher les résultats** : un tableau est affiché avec le nom de la fonction, le pourcentage de vulnérabilité, le pourcentage de sécurité, et le verdict (`SAFE` ou `VULNERABLE`). Si des annotations sont présentes dans le fichier Java (voir ci-dessous), les colonnes `Ground Truth` et `Status` sont ajoutées, ainsi qu'un score d'accuracy final.

## Annotations de vérité terrain

Pour comparer les prédictions à la réalité, on peut annoter les méthodes Java avec un commentaire `// @safe` ou `// @vulnerable` sur la ligne précédant la signature :

```java
// @safe
public User getUserById(Connection conn, int userId) throws SQLException { ... }

// @vulnerable
public User loginUser(Connection conn, String username, String password) throws SQLException { ... }
```

Le script détecte automatiquement ces annotations et adapte l'affichage en conséquence.

## Utilisation

```bash
# Fichier par défaut (data/samples/TestFunctions.java)
make predict

# Fichier spécifique
make predict FILE=chemin/vers/fichier.java

# Directement
python 05_predict.py chemin/vers/fichier.java
python 05_predict.py chemin/vers/fichier.java --model data/processed/model_best.keras
```

## Fichiers requis

| Fichier | Produit par |
|---|---|
| `model_best.keras` | `03_grid_search.py` |
| `tokenizer.pkl` | `02_tokenize_dataset.py` |
| `stats.txt` | `02_tokenize_dataset.py` |

## Résultats sur `data/samples/TestFunctions.java`

Comparaison entre le modèle **sans augmentation** (Juliet seul, ~80% vulnérables) et **avec augmentation** (5000 entrées, 50/50) :

| Fonction | Ground Truth | Sans augmentation | Avec augmentation |
|---|---|---|---|
| `getUserById` | SAFE | VULNERABLE (99.7%)  | SAFE (4.1%)  |
| `updateUserEmail` | SAFE | VULNERABLE (98.5%)  | SAFE (0.5%)  |
| `deleteUserById` | SAFE | VULNERABLE (100.0%)  | SAFE (1.0%)  |
| `searchProductsByCategory` | SAFE | VULNERABLE (100.0%)  | SAFE (1.1%)  |
| `loginUser` | VULNERABLE | SAFE (34.3%)  | VULNERABLE (99.9%)  |
| `searchUsersByName` | VULNERABLE | VULNERABLE (85.3%)  | VULNERABLE (99.5%)  |
| `deleteUserByUsername` | VULNERABLE | SAFE (6.9%)  | VULNERABLE (99.8%)  |
| `getProductByName` | VULNERABLE | VULNERABLE (86.0%)  | VULNERABLE (97.0%)  |
| **Accuracy** | | **2/8 (25%)** | **8/8 (100%)** |

## Modules utilisés

- `src/parsing/java.py` : extraction des fonctions Java et lecture des annotations `@safe`/`@vulnerable`
- `src/preprocessing/code.py` : normalisation symbolique du code
- `src/dataset/tokenizer.py` : chargement du tokenizer et encodage des séquences
