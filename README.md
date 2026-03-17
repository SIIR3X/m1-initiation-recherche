# Initiation a la recherche - M2

Ce projet detecte les lignes vulnerables d une SQLi locale en `java.sql`
a l interieur d une meme methode Java.

La pipeline actuelle :
- construit un dataset de fonctions vulnerables seulement
- calcule automatiquement les lignes cibles
- tokenise chaque ligne avec une fenetre de contexte locale
- entraine un modele `LSTM` de localisation
- predit une liste de numeros de lignes pour chaque fonction

La regle ciblee est simple :
- une ligne cible est un sink qui execute un SQL dangereux
- une ligne cible est aussi une ligne de variable SQL dangereuse
- si plusieurs sinks existent, plusieurs lignes sont renvoyees

## Documentation

| Etape | Description | Doc |
|---|---|---|
| 00 | Historique des reunions | [docs/00_reunions.md](docs/00_reunions.md) |
| 01 | Construction du dataset | [docs/01_build_dataset.md](docs/01_build_dataset.md) |
| 02 | Tokenisation | [docs/02_tokenize_dataset.md](docs/02_tokenize_dataset.md) |
| 03 | Entrainement du localisateur | [docs/03_grid_search.md](docs/03_grid_search.md) |
| 04 | Evaluation | [docs/04_evaluate_model.md](docs/04_evaluate_model.md) |
| 05 | Prediction | [docs/05_predict.md](docs/05_predict.md) |

## Pipeline rapide

```bash
make build_dataset
make tokenize
make grid_search
make evaluate
make predict FILE=data/samples/TestFunctions.java
```
