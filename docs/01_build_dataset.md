# 01 - Construction du dataset

## But

Ce script construit `dataset.csv` a partir de Juliet, puis ajoute si besoin des
exemples synthetiques pour atteindre une taille et un ratio de classes voulus.

La regle de label est locale et simple :

- `1` si la methode execute un SQL tainted
- `0` sinon

On ne reprend donc pas les labels Juliet uniquement a partir du nom de methode.

## Entree

- un dossier Juliet contenant des fichiers `.java`
- un chemin de sortie CSV
- optionnellement `--n_total`
- optionnellement `--safe_pct`

## Etapes

1. Parcourir tous les fichiers Java du dossier.
2. Extraire les methodes et nettoyer leur corps.
3. Garder seulement les methodes qui ont un signal SQL exploitable.
4. Recalculer le label avec le preprocesseur structurel.
5. Dedoublonner les lignes.
6. Ajouter des snippets synthetiques si `--n_total` est demande.

## Idee de l augmentation

Les snippets generes couvrent surtout :

- SQL safe prepare puis execute
- SQL tainted stocke dans une variable puis execute
- SQL tainted construit mais non execute
- `prepareStatement(...)` tainted mais non execute
- batch safe et batch tainted
- methodes mixtes safe puis vulnerable

Chaque snippet synthetique est valide par la meme logique structurelle que le
reste de la pipeline. Cela evite les exemples contradictoires.

## Sortie

| Colonne | Description |
|---|---|
| `code_snippet` | Corps de methode Java nettoye |
| `is_vulnerable` | Label binaire `0` ou `1` |

## Utilisation

```bash
python scripts/01_build_dataset.py <dossier_juliet> <sortie.csv>
python scripts/01_build_dataset.py <dossier_juliet> <sortie.csv> --n_total 10000 --safe_pct 50
```

## Parametres utiles

| Argument | Role | Defaut |
|---|---|---|
| `--n_total` | Taille totale cible | pas d augmentation |
| `--safe_pct` | Pourcentage cible de methodes safe | `50.0` |
| `--seed` | Seed de generation | `42` |

## Modules relies

- `scripts/01_build_dataset.py`
- `src/parsing/java.py`
- `src/parsing/juliet.py`
- `src/dataset/augmentation.py`
- `src/preprocessing/code.py`
