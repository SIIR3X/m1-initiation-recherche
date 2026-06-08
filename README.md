# Initiation à la recherche (M1) : détection et localisation de SQLi

Projet d'initiation à la recherche de Master 1. Deux modèles LSTM analysent des
méthodes Java qui utilisent `java.sql` :

1. **Modèle 1, détection** : la méthode est-elle vulnérable à une injection SQL ?
2. **Modèle 2, localisation** : dans une méthode vulnérable, quelles lignes
   portent la faille ? Une ligne ciblée est soit la construction d'une requête
   SQL dangereuse, soit le sink JDBC qui l'exécute.

Les deux modèles s'utilisent en chaîne : seules les méthodes signalées par le
modèle 1 passent au modèle 2.

Les données d'entraînement viennent de la suite Juliet du NIST (CWE-89,
Java), complétée par des méthodes synthétiques. Les labels ne sont pas repris
de Juliet : ils sont recalculés à partir du corps de chaque méthode.

## Résultats

Résultats rapportés dans le rapport du projet :

- **détection** : 99,2 % de précision et 82,3 % de rappel sur un jeu de test
  indépendant ;
- **localisation** : 99,38 % d'exact match par fonction ;
- sur OWASP WebGoat, sans réentraînement : 11 méthodes signalées, dont
  7 vulnérabilités confirmées.

Sur les fichiers d'exemple du dépôt, les modèles livrés classent correctement
les 100 méthodes annotées de `data/samples/TestFunctions_m1.java` (détection)
et retrouvent exactement les lignes des 100 méthodes de
`data/samples/TestFunctions.java` (localisation).

## Organisation

```
models/
  detection/       modèle 1 livré : model.keras, tokenizer.pkl, stats.txt,
                   run.py et un exemple (input.java, output.java)
  localization/    modèle 2 livré, même structure
scripts/
  00_download_dataset.sh
  predict.py       les deux modèles en chaîne sur un fichier Java
  detection/       01 à 05 : dataset, tokenisation, entraînement, évaluation, prédiction
  localization/    01 à 05 : même découpage pour le modèle 2
src/               code partagé : parsing Java, prétraitement, dataset, modèle,
                   et src/localization/ pour l'étiquetage et l'inférence ligne à ligne
data/samples/      fichiers Java annotés (// @vulnerable, // @safe)
docs/              une page par étape et par modèle, et l'historique des réunions
```

## Installation

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

Testé avec Python 3.13. Le `Makefile` utilise `.venv/bin/python` s'il existe.

## Utilisation

Avec les modèles livrés, sans rien réentraîner :

```bash
make predict                                   # les deux modèles en chaîne
make predict FILE=chemin/vers/Fichier.java
make detection-predict                         # modèle 1 seul
make localization-predict                      # modèle 2 seul
make detection-run                             # réécrit models/detection/output.java
make localization-run                          # réécrit models/localization/output.java
```

Pour reconstruire les données et réentraîner :

```bash
make download                                  # Juliet CWE-89 dans data/raw
make detection-pipeline                        # dataset, tokenisation, entraînement, évaluation
make localization-pipeline
```

Les résultats d'entraînement sont écrits dans `data/processed/` (non suivi par
git). Les modèles livrés dans `models/` ne sont jamais écrasés : pour en
adopter un nouveau, copier le modèle, le tokenizer et les stats produits.

`make help` liste toutes les cibles.

## Documentation

| Étape | Modèle 1, détection | Modèle 2, localisation |
|---|---|---|
| 01 Construction du dataset | [docs/detection/01](docs/detection/01_build_dataset.md) | [docs/localization/01](docs/localization/01_build_dataset.md) |
| 02 Tokenisation | [docs/detection/02](docs/detection/02_tokenize_dataset.md) | [docs/localization/02](docs/localization/02_tokenize_dataset.md) |
| 03 Entraînement | [docs/detection/03](docs/detection/03_grid_search.md) | [docs/localization/03](docs/localization/03_grid_search.md) |
| 04 Évaluation | [docs/detection/04](docs/detection/04_evaluate_model.md) | [docs/localization/04](docs/localization/04_evaluate_model.md) |
| 05 Prédiction | [docs/detection/05](docs/detection/05_predict.md) | [docs/localization/05](docs/localization/05_predict.md) |

Historique des réunions : [docs/reunions.md](docs/reunions.md).

## Limites et perspectives

- Le périmètre est volontairement restreint : injections SQL locales à une
  méthode, en Java avec `java.sql`.
- Les scores élevés doivent beaucoup au prétraitement ciblé (normalisation des
  variables, marquage des entrées externes et des sinks JDBC).
- Le jeu de données du modèle 2 se reconstruit à l'identique de celui du
  modèle livré. Pour le modèle 1, les données sont identiques mais le
  découpage train/val/test du modèle livré (6398/633/2969) ne se reproduit
  pas avec le code versionné (7221/852/1927) : un réentraînement ne donnera
  pas exactement le même modèle.
- Un troisième modèle, la suggestion de correctif, était prévu dans la
  pipeline initiale et n'a pas été réalisé.
