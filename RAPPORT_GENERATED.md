# Détection d'injections SQL par apprentissage automatique
## Cheminement de conception et choix techniques

---

## 1. Contexte et objectif

L'objectif est de détecter automatiquement les injections SQL (CWE-89) dans du code Java, en utilisant un modèle d'apprentissage automatique entraîné sur le dataset synthétique Juliet.

Une injection SQL survient lorsqu'une entrée utilisateur non filtrée est insérée directement dans une requête SQL :

```java
// Vulnérable — l'utilisateur contrôle data
String query = "SELECT * FROM users WHERE id='" + data + "'";
stmt.executeQuery(query);

// Sûr — paramètre lié, pas d'injection possible
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id=?");
ps.setString(1, data);
```

---

## 2. Dataset : Juliet

### Pourquoi Juliet ?
Le dataset Juliet (NIST) est un benchmark standard pour la détection de vulnérabilités. Il contient des paires de fonctions Java synthétiques : une version vulnérable (`bad`) et une version corrigée (`goodB2G`) pour chaque pattern de vulnérabilité.

### Labellisation
Les fonctions sont labellisées selon leur nom :

| Nom de fonction | Label | Raison |
|---|---|---|
| `bad`, `badSink`, `badSource` | 1 | Vulnérable par construction |
| `goodG2B` | 1 | Sûr en entrée mais vulnérable en sortie |
| `goodB2G` | 0 | Vulnérable en entrée mais sécurisé en sortie |

### Déséquilibre initial
Le dataset extrait présente un déséquilibre 80/20 (1489 vulnérables / 375 sûrs). Ce déséquilibre est géré par **RandomOverSampler** pendant l'entraînement.

---

## 3. Premier essai : LSTM simple sur tokens bruts

### Approche
Tokenisation mot-à-mot du code Java, puis LSTM classique.

### Problème rencontré
Le modèle plafonnait à ~79% d'accuracy et prédisait systématiquement la classe majoritaire. La tokenisation naïve ne permettait pas de distinguer les patterns vulnérables des patterns sûrs — les deux types de snippets partagent les mêmes mots-clés (`executeQuery`, `String`, `Connection`...).

### Diagnostic
Un LSTM apprend des dépendances séquentielles longues. Ici, la distinction repose sur des **signaux locaux ponctuels** (`+` vs `?`), pas sur des dépendances longues distance.

---

## 4. Deuxième essai : MLP sur features binaires

### Idée
Plutôt que de laisser le modèle découvrir les patterns, on les code explicitement sous forme de **19 features binaires** :

| Feature | Vulnérable | Sûr |
|---|---|---|
| `concat_in_query` | 283 | 0 |
| `create_statement` | 1132 | 0 |
| `execute_direct` | 849 | 0 |
| `prepare_statement` | 473 | 375 |
| `bound_param` | 60 | 308 |

### Résultats
- val_accuracy : **94.91%**
- Precision : **100%** — zéro fausse alarme
- Convergence dès l'epoch 3

### Limite fondamentale
Le MLP ne comprend pas le **flux de données**. Il rate les variables intermédiaires :

```java
// Ce cas est rateé : concat_in_query non détecté
// car la concaténation n'est pas directement dans executeQuery()
String query = "SELECT * FROM users WHERE id='" + data + "'";
stmt.executeQuery(query);  // <- query est une variable, pas une concaténation directe
```

Le MLP prédit "sûr" car `concat_in_query` est absent — il ne voit pas que `query` a été construite par concaténation.

---

## 5. Retour au BiLSTM avec tokenisation améliorée

### Pourquoi BiLSTM ?
Un **BiLSTM** (bidirectionnel) lit la séquence dans les deux sens. Il peut donc :
- Lire `query = ... + data + ...` (début du snippet)
- Et relier cette information à `executeQuery(query)` (fin du snippet)

Ce que le LSTM simple ne faisait pas efficacement car il ne lit que dans un sens.

### Tokenisation orientée Java/SQL
On remplace les patterns significatifs **avant** la tokenisation :

| Pattern | Token |
|---|---|
| `+` | `CONCAT` |
| `= ?` | `EQ_BOUND_PARAM` |
| `?` | `BOUND_PARAM` |
| `"SELECT ..."` | `SQL_SELECT` |

Le bruit est supprimé (logs, null checks, finally...) pour réduire le vocabulaire de 240 → 178 tokens.

### Résultats
- val_accuracy : **97.32%**
- Meilleure généralisation que le MLP seul

### Problème : overfitting
Certaines configurations atteignent 100% de val_accuracy sur Juliet. Le dataset est synthétique et très structuré — avec 178 tokens, le modèle peut mémoriser les 373 exemples du jeu de test. La régularisation L2 + Dropout a été ajoutée pour limiter ce phénomène.

---

## 6. Solution finale : modèle hybride BiLSTM + features binaires

### Motivation
Ni le MLP ni le BiLSTM seul n'est suffisant :
- Le MLP rate les variables intermédiaires
- Le BiLSTM seul ne généralise pas bien sur les cas hors-distribution (prédit tout comme vulnérable sur du vrai code Java)

La combinaison des deux tire parti des forces de chaque approche.

### Architecture

```
Code brut
    ↓                          ↓
Tokenisation Java/SQL    19 Features binaires
    ↓                          ↓
Embedding(vocab, dim)    Dense(32, relu)
    ↓                          ↓
BiLSTM(units, →←)        Dropout
    ↓
Dropout
    ↓
BiLSTM(units//2, →←)
    ↓                          ↓
         Concatenate([x, f])
                ↓
           Dense(32, relu)
                ↓
            sigmoid → [0, 1]
```

**Pourquoi cette fusion ?**
- Le BiLSTM fournit un contexte séquentiel (flux de données, variables intermédiaires)
- Les features binaires ancrent les règles explicites indépendamment du contexte
- La couche Dense finale apprend à arbitrer entre les deux signaux

### Régularisation
Trois mécanismes combinés pour éviter l'overfitting sur Juliet :
- **L2** sur les poids LSTM et Dense — pénalise les grands poids
- **Dropout** après chaque couche LSTM et Dense — désactive aléatoirement des neurones
- **ReduceLROnPlateau** — divise le learning rate par 2 si la val_loss stagne 3 epochs

---

## 7. Gestion des hyperparamètres : Grid Search

### Paramètres explorés

| Paramètre | Valeurs | Rôle |
|---|---|---|
| `embedding_dim` | 32, 64 | Dimension des vecteurs de tokens |
| `lstm_units` | 32, 64 | Capacité des couches BiLSTM |
| `dropout` | 0.3, 0.4, 0.5 | Force de régularisation |
| `l2_reg` | 0.0001, 0.0005, 0.001 | Pénalité sur les poids |

**36 combinaisons** testées avec EarlyStopping (patience=7) et ReduceLROnPlateau.

### Critère de sélection
Les combinaisons atteignant **100% de val_accuracy sont écartées** — sur un dataset synthétique comme Juliet, 100% indique une mémorisation plutôt qu'un apprentissage. Le meilleur modèle est sélectionné parmi ceux strictement inférieurs à 100%.

### Meilleurs paramètres
`embedding_dim=32, lstm_units=32, dropout=0.4, l2_reg=0.0001` → **99.73% val_accuracy**

---

## 8. Biais du dataset et augmentation

### Biais identifié
Dans Juliet, tous les snippets sûrs avec `prepareStatement` ont systématiquement **deux** `setString`. Le modèle a appris cette corrélation accidentelle et classait comme vulnérable tout snippet avec un seul `setString` :

```java
// Classé VULNÉRABLE à tort — un seul setString
PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id=?");
ps.setString(1, userId);  // ← un seul paramètre
ResultSet rs = ps.executeQuery();
```

### Solution : augmentation dans `build_dataset.py`
On génère des snippets synthétiques avec **N variations** via `--augment N` :
- Sûrs : `prepareStatement` + 1, 2 ou 3 paramètres, pour `SELECT`/`INSERT`/`UPDATE`/`DELETE`
- Vulnérables : variable intermédiaire, `StringBuilder`, `String.format`

Les variations portent sur les noms de colonnes, variables, tables et types de paramètres pour éviter que le modèle mémorise les templates eux-mêmes.

---

## 9. Résultats finaux

### Métriques sur le dataset (jeu de test 20%)

| Métrique | MLP | BiLSTM | **Hybride** |
|---|---|---|---|
| Accuracy | 94.91% | 87.13% | **94.42%** |
| Precision | 100% | 99.60% | **100%** |
| Recall | 93.62% | 84.23% | **92.74%** |
| F1-score | 96.71% | 91.27% | **96.24%** |

### Test sur code Java réel (TestCase.java)

| Fonction | Pattern | Score | Verdict | Correct |
|---|---|---|---|---|
| `getUserById` | Variable intermédiaire | 96.3% | 🔴 VULNÉRABLE | ✅ |
| `getUserByName` | Concat directe | 98.7% | 🔴 VULNÉRABLE | ✅ |
| `getUserSafe` | PreparedStatement 1 param | 19.8% | 🟢 SÛR | ✅ |
| `insertUser` | Variable intermédiaire | 97.4% | 🔴 VULNÉRABLE | ✅ |
| `insertUserSafe` | PreparedStatement 2 params | 18.2% | 🟢 SÛR | ✅ |

**5/5 corrects** — y compris les cas difficiles avec variable intermédiaire.

### Interprétation
- **Precision 100%** : en production, chaque alerte est fiable
- **Recall 92.74%** : ~7% des vulnérabilités réelles sont manquées
- Le modèle hybride est légèrement en dessous du MLP sur les métriques brutes, mais **généralise mieux** sur du code réel

---

## 10. Limites et perspectives

### Limites actuelles
- Dataset Juliet synthétique et structuré → généralisation limitée sur du code Java en production
- 178 tokens de vocabulaire → tokens inconnus dans du vrai code ignorés
- Pas de compréhension sémantique profonde (alias de variables sur plusieurs fichiers, appels de méthodes imbriqués...)

### Pistes d'amélioration
- Entraîner sur de vrais projets Java open-source avec des vulnérabilités connues (CVE)
- Utiliser un modèle pré-entraîné sur du code (CodeBERT, GraphCodeBERT)
- Analyser le graphe d'appel plutôt que les fonctions isolées