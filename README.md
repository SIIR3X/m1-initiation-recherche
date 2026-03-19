# Initiation a la recherche - M2

Ce projet localise les lignes vulnerables d une SQLi locale en `java.sql`
dans une meme methode Java.

Le modele 2 prend en entree une fonction vulnerable et renvoie une liste de
numeros de lignes. Une ligne cible peut etre :
- un sink JDBC qui execute un SQL dangereux
- une ligne de variable SQL dangereuse qui mene a ce sink

La pipeline actuelle :
- construit un dataset `vulnerable-only`
- calcule automatiquement les lignes cibles
- tokenise chaque ligne avec une fenetre de contexte
- entraine un `LSTM`
- applique un petit post-processing local sur les lignes predites

## Documentation

| Etape | Description | Doc |
|---|---|---|
| 00 | Historique des reunions | [docs/00_reunions.md](docs/00_reunions.md) |
| 01 | Construction du dataset M2 | [docs/01_build_dataset.md](docs/01_build_dataset.md) |
| 02 | Tokenisation ligne par ligne | [docs/02_tokenize_dataset.md](docs/02_tokenize_dataset.md) |
| 03 | Entrainement du localisateur | [docs/03_grid_search.md](docs/03_grid_search.md) |
| 04 | Evaluation interne | [docs/04_evaluate_model.md](docs/04_evaluate_model.md) |
| 05 | Prediction sur un fichier Java | [docs/05_predict.md](docs/05_predict.md) |

## Commandes utiles

```bash
make build_dataset
make tokenize
make grid_search
make evaluate
make predict FILE=data/samples/TestFunctions.java
```

## Package autonome

Le dossier [model2](model2) contient une version autonome du localisateur :
- `input.java`
- `output.java`
- `code/` avec le preprocessing, le post-processing, le tokenizer et le modele

Execution :

```bash
./.venv/bin/python model2/code/postprocess.py
```
