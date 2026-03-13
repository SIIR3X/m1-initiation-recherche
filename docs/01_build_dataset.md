# 01 - Construction du dataset

## Ce que fait ce script

Ce script prend les fichiers Java du benchmark **Juliet** et construit un fichier CSV prêt à être utilisé pour entraîner le modèle. Chaque ligne du CSV représente une fonction Java avec une étiquette : **vulnérable** (1) ou **sûre** (0).

## Etapes principales

- **Parcourir les fichiers Java** : le script lit tous les fichiers `.java` dans le dossier Juliet fourni en entrée.

- **Extraire les fonctions** : pour chaque fichier, il extrait les méthodes Java qui contiennent du code SQL (présence d'un mot-clé SQL et d'un appel `execute`).

- **Attribuer un label** : le nom de la fonction détermine son label. Par exemple, une fonction nommée `bad` ou `badSink` est étiquetée vulnérable, `goodB2G` est étiquetée sûre. C'est une convention propre au benchmark Juliet.

- **Nettoyer le code** : les commentaires et les accolades externes sont supprimés pour ne garder que le corps utile de la fonction.

- **Augmentation synthétique (optionnelle)** : si `--n_total` est fourni, le script génère des snippets synthétiques au format Juliet pour atteindre le nombre et l'équilibre cible. Chaque snippet combine une **source** (comment la variable utilisateur est obtenue), un **sink SQL** (safe ou vulnérable), et un wrapper `try-catch-finally` identique au boilerplate Juliet. L'objectif est d'exposer le modèle à des noms de variables variés (`username`, `password`, `searchQuery`…) dans des structures identiques à Juliet, afin qu'il apprenne que le nom de variable n'est pas le signal discriminant.

- **Dédoublonner et sauvegarder** : les entrées en double sont supprimées, puis le résultat est écrit dans un fichier CSV.

## Utilisation

```bash
python 01_build_dataset.py <dossier_juliet> <sortie.csv>
python 01_build_dataset.py <dossier_juliet> <sortie.csv> --n_total 5000 --safe_pct 50
```

| Argument | Description | Défaut |
|---|---|---|
| `--n_total N` | Nombre total d'entrées cible après augmentation | pas d'augmentation |
| `--safe_pct F` | Pourcentage d'entrées sûres voulu (ex : 50 pour 50/50) | 50 |

Le script calcule automatiquement combien d'entrées safe et vulnérables générer pour atteindre la cible, en soustrayant ce que Juliet apporte déjà.

## Fichier produit

| Fichier | Description |
|---|---|
| `dataset.csv` | Colonnes : `code_snippet` (le code Java nettoyé), `is_vulnerable` (0 ou 1) |

## Modules utilisés

- `src/parsing/java.py` : extraction et nettoyage des fonctions Java
- `src/parsing/juliet.py` : labellisation selon les conventions Juliet
- `src/dataset/augmentation.py` : génération de snippets synthétiques au format Juliet
