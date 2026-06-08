# 01 - Construction du dataset (modele 1, detection)

## But
Cette etape construit `data/processed/detection_dataset.csv` a partir de Juliet puis
complete le corpus avec des snippets synthetiques. La version finale garde :
- des methodes SQL safe
- des methodes SQL vulnerable
- des methodes sans SQL, encodees ensuite comme `NO_SQL`

## Regle de label
- `1` si la methode execute localement un SQL tainted
- `0` sinon

Le label Juliet n est donc pas utilise tel quel. Le label est recalcule a partir
du corps reel de la methode.

## Etapes
1. Parcourir les fichiers `.java` de Juliet.
2. Extraire les methodes avec `extract_functions(...)`.
3. Nettoyer leur corps et appeler `preprocess(...)`.
4. Garder toute methode dont le preprocessing produit une sequence non vide.
5. Recalculer `is_vulnerable` avec `is_structurally_vulnerable(...)`.
6. Dedoublonner les couples `(code_snippet, is_vulnerable)`.
7. Si `--n_total` est demande, ajouter des snippets synthetiques valides.

## Choix final pour l augmentation
Le build final reserve volontairement une place aux snippets synthetiques :
- cible `10000` exemples
- cible `5000` safe et `5000` vulnerable
- au moins `1000` synthetiques safe
- au moins `1000` synthetiques vulnerable

Concretement, le script limite une partie des exemples Juliet pour laisser une
place aux familles synthetiques utiles. Cela evite de perdre les cas difficiles
quand Juliet contient trop de `SAFE`.

## Familles synthetiques importantes
- `PreparedStatement` safe avec `setXxx(...)`
- concat, `String.format`, `StringBuilder`, alias, batch vulnerable
- SQL construit mais jamais execute
- SQL dangereux construit puis execution finale d un litteral safe
- methodes `NO_SQL`

Chaque snippet synthetique est controle avant ajout :
- `preprocess(snippet)` doit etre non vide
- `is_structurally_vulnerable(snippet)` doit correspondre au label attendu

## Sortie
| Colonne | Description |
|---|---|
| `code_snippet` | corps de methode Java nettoye |
| `is_vulnerable` | `0` ou `1` |

## Utilisation
```bash
python scripts/detection/01_build_dataset.py <juliet_dir> <output.csv>
python scripts/detection/01_build_dataset.py <juliet_dir> <output.csv> --n_total 10000 --safe_pct 50
make detection-dataset
```

## Modules relies
- `scripts/detection/01_build_dataset.py`
- `src/parsing/juliet.py`
- `src/dataset/augmentation.py`
- `src/dataset/augmentation_builders.py`
- `src/preprocessing/code.py`
