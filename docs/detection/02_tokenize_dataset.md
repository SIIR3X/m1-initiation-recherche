# 02 - Tokenisation du dataset (modele 1, detection)

## But
Cette etape transforme chaque methode Java en une petite sequence lexicale.
On ne donne pas le code brut au modele. On lui donne une version normalisee,
plus proche du code reel que la V1 structurelle, mais bien moins bruitee.

La version finale garde aussi les methodes sans SQL via des tokens `NO_SQL`.

## Etapes
1. Lire `code_snippet` et `is_vulnerable`.
2. Appliquer `preprocess(...)`.
3. Obtenir une sequence `METHOD_START ... METHOD_END`.
4. Creer des groupes `label + hash(preprocessed)` pour limiter les doublons
   entre `train`, `val` et `test`.
5. Construire le vocabulaire sur le split `train`.
6. Encoder en entiers puis padder a `maxlen=256`.

## Table des tokens importants
| Token ou famille | Sens |
|---|---|
| `METHOD_START`, `METHOD_END` | bornes de sequence |
| `SQL_LIT` | chaine qui ressemble a du SQL |
| `STR_LIT`, `NUM_LIT`, `CHAR_LIT` | autres litteraux |
| `VAR_1`, `VAR_2`, ... | variable locale normalisee |
| `EXT_1`, `EXT_2`, ... | variable externe ou parametre |
| `prepareStatement`, `createStatement` | creation d objets JDBC |
| `executeQuery`, `executeUpdate`, `execute`, `executeBatch` | sinks JDBC |
| `addBatch` | ajout dans un batch |
| `SET_PARAM` | `setString`, `setInt`, `setObject`, etc. |
| `StringBuilder`, `append`, `toString`, `format` | construction de chaine |
| `CALL`, `GET_VALUE`, `FIELD` | appel inconnu, getter, acces champ |
| `=`, `+`, `.`, `(`, `)`, `;` | structure syntaxique conservee |
| `NO_SQL` | methode sans signal SQL/JDBC |
| `NON_SQL_LOOP`, `NON_SQL_BRANCH` | boucle ou branchement non SQL |
| `NON_SQL_RETURN`, `NON_SQL_CALL` | retour ou appel non SQL |
| `NON_SQL_COLLECTION`, `NON_SQL_BUILDER` | conteneur ou builder non SQL |
| `NON_SQL_CONCAT`, `NON_SQL_ASSIGN` | concat ou affectation non SQL |
| `HAS_SQL_SINK`, `NO_SQL_SINK` | presence ou absence de sink SQL |
| `HAS_DYNAMIC_SQL`, `HAS_BUILDER_SQL`, `HAS_FORMAT_SQL` | resume de construction SQL |
| `EXEC_LITERAL_ARG`, `EXEC_DYNAMIC_ARG` | type d argument execute |
| `PREPARE_LITERAL_ARG`, `PREPARE_DYNAMIC_ARG` | type d argument prepare |
| `DYNAMIC_SQL_NO_EXEC` | SQL dynamique construit sans execution |
| `DYNAMIC_SQL_IGNORED`, `BUILDER_SQL_IGNORED` | SQL dynamique present mais sink final safe |
| `SQL_RESULT_ONLY`, `SQL_METADATA_ONLY`, `SQL_STORED_ONLY` | SQL conserve seulement comme resultat ou metadata |

## Exemples
- vulnerable :
  `METHOD_START String VAR_1 = SQL_LIT + EXT_1 + STR_LIT ; Statement VAR_2 = EXT_2 . createStatement ( ) ; ResultSet VAR_3 = VAR_2 . executeQuery ( VAR_1 ) ; METHOD_END`
- safe :
  `METHOD_START String VAR_1 = SQL_LIT ; PreparedStatement VAR_2 = EXT_1 . prepareStatement ( VAR_1 ) ; VAR_2 . SET_PARAM ( NUM_LIT , EXT_2 ) ; ResultSet VAR_3 = VAR_2 . executeQuery ( ) ; METHOD_END`
- non SQL :
  `METHOD_START NO_SQL NON_SQL_LOOP NON_SQL_RETURN NON_SQL_ASSIGN METHOD_END`
- safe avec bruit SQL :
  `... execute ( SQL_LIT ) ... DYNAMIC_SQL_IGNORED`
- safe sans sink :
  `... NO_SQL_SINK HAS_DYNAMIC_SQL DYNAMIC_SQL_NO_EXEC SQL_METADATA_ONLY`

## Fichiers produits
| Fichier | Description |
|---|---|
| `X_train.npy`, `X_val.npy`, `X_test.npy` | sequences encodees |
| `y_train.npy`, `y_val.npy`, `y_test.npy` | labels |
| `tokenizer.pkl` | tokenizer deterministe |
| `split_manifest.csv` | split et texte preprocesse |
| `stats.txt` | `vocab_size`, `maxlen`, tailles et seed |

## Utilisation
```bash
python scripts/detection/02_tokenize_dataset.py data/processed/detection_dataset.csv --maxlen 256
make detection-tokenize
```
