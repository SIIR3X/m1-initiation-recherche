# Initiation a la recherche - M1

Ce projet detecte des SQLi locales en `java.sql` a l interieur d une meme
methode Java. La version finale retenue est une pipeline `V2-B` :

- construction d un dataset Juliet + snippets synthetiques
- preprocessing lexical leger, plus proche du code reel
- prise en compte des methodes SQL et des methodes `NO_SQL`
- tokenisation deterministe
- modele `LSTM`
- selection finale du meilleur modele selon la robustesse sur `TestFunctions.java`

La regle ciblee est simple :

- `VULNERABLE` si la methode execute localement un SQL tainted
- `SAFE` sinon

## Documentation

| Etape | Description | Doc |
|---|---|---|
| 00 | Historique des reunions | [docs/00_reunions.md](docs/00_reunions.md) |
| 01 | Construction du dataset | [docs/01_build_dataset.md](docs/01_build_dataset.md) |
| 02 | Tokenisation | [docs/02_tokenize_dataset.md](docs/02_tokenize_dataset.md) |
| 03 | Entrainement et grid search | [docs/03_grid_search.md](docs/03_grid_search.md) |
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
