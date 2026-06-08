# 01 - Construction du dataset (modele 2, localisation)

## But
Cette etape construit `data/processed/localization_dataset.csv`.
Le dataset final contient uniquement des methodes vulnerables, car le modele 2
sert a localiser les lignes d une faille deja presente.

## Regle de label
Chaque fonction garde une liste de lignes vulnerables.
Une ligne est ciblee si :
- elle construit une variable SQL dangereuse utilisee plus tard
- elle est un sink JDBC qui execute ce SQL dangereux

Donc on ne produit plus un simple label `SAFE` ou `VULNERABLE`.
On produit une localisation ligne par ligne.

## Entree
- fonctions Juliet en `java.sql`
- snippets synthetiques vulnerables

Le label Juliet n est pas pris tel quel.
Les lignes cibles sont recalculees a partir du corps de la methode.

## Etapes
1. Parcourir les fichiers `.java` de Juliet.
2. Extraire les methodes avec `extract_functions(...)`.
3. Garder seulement les methodes reconnues comme vulnerables localement.
4. Calculer `vulnerable_lines` avec `analyze_function_lines(...)`.
5. Dedoublonner les couples `(function_source, vulnerable_lines)`.
6. Si `--n_total` est demande, completer avec des snippets synthetiques.

## Familles synthetiques importantes
- concat SQL executee
- alias simple ou chaine d alias
- `PreparedStatement` tainted execute plus bas
- `StringBuilder`, `String.format`, batch
- SQL multi ligne
- flux mixte safe puis unsafe dans la meme fonction

L augmentation sert surtout a couvrir les motifs que Juliet voit peu.

## Colonnes du CSV
| Colonne | Sens |
|---|---|
| `function_name` | nom de la methode |
| `function_source` | source complete de la methode |
| `vulnerable_lines` | liste JSON des lignes cibles |
| `n_vulnerable_lines` | nombre de lignes cibles |
| `origin` | `juliet` ou `synthetic` |

## Fichier produit
- `data/processed/localization_dataset.csv`

## Commandes
```bash
python scripts/localization/01_build_dataset.py <juliet_dir> data/processed/localization_dataset.csv
python scripts/localization/01_build_dataset.py <juliet_dir> data/processed/localization_dataset.csv --n_total 4000
make localization-dataset
```

## Modules relies
- `scripts/localization/01_build_dataset.py`
- `src/localization/dataset.py`
- `src/localization/labels.py`
- `src/parsing/java.py`
