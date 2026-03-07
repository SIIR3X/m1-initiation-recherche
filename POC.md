# Proof of concept

## Pipeline d'entraînement

![Pipeline](images/poc.png)

## Méthodes d'exécution SQL en Java (JDBC)

| Méthode | Usage | Détecté |
|---|---|---|
| `stmt.execute("..." + var + "...")` | Toute requête SQL | ✅ |
| `stmt.executeQuery("..." + var + "...")` | SELECT | ✅ |
| `stmt.executeUpdate("..." + var + "...")` | INSERT / UPDATE / DELETE | ✅ |
| `stmt.executeBatch("..." + var + "...")` | Lot de requêtes | ✅ |
| `conn.prepareStatement("..." + var + "...")` | Mauvaise utilisation | ✅ |
| `conn.prepareStatement("...?")` + `setString()` | Requête paramétrée | ✅ (sûr) |
| `stmt.execute(query)` (variable intermédiaire) | Concaténation indirecte | ❌ |
| `stmt.executeQuery(query)` (variable intermédiaire) | Concaténation indirecte | ❌ |
| `stmt.executeUpdate(query)` (variable intermédiaire) | Concaténation indirecte | ❌ |

## Configuration d'entraînement

| Paramètre | Valeur |
|---|---|
| Modèle de base | `microsoft/codebert-base` |
| Max token length | 512 |
| Batch size | 8 |
| Learning rate | 2e-5 |
| Epochs | 3 |
| Weight decay | 0.01 |
| Early stopping patience | 2 |
| Dataset | Juliet Java CWE-89 |
| Split | 80% train / 10% val / 10% test |

- **Modèle de base** : CodeBERT pré-entraîné sur du code source multilangage (GitHub)
- **Max token length** : longueur maximale des séquences passées au modèle, les snippets plus longs sont tronqués
- **Batch size** : nombre d'exemples traités simultanément à chaque étape d'entraînement
- **Learning rate** : vitesse d'adaptation des poids du modèle à chaque itération
- **Epochs** : nombre de passes complètes sur le dataset d'entraînement
- **Weight decay** : régularisation pour éviter l'overfitting en pénalisant les grands poids
- **Early stopping patience** : arrêt anticipé si le F1 ne s'améliore pas pendant 2 epochs consécutives
- **Dataset** : benchmark synthétique Juliet couvrant les 4 sources d'injection (TCP, env, HTTP, fichier)
- **Split** : répartition stratifiée pour conserver la distribution vulnérable/sûr dans chaque set

## Résultats sur le test set

| Métrique | Valeur |
|---|---|
| Accuracy | 1.0000 |
| Precision | 1.0000 |
| Recall | 1.0000 |
| F1-Score | 1.0000 |
| Confiance moyenne | 0.9998 |

### Matrice de confusion

| | Prédit Sûr | Prédit Vulnérable |
|---|---|---|
| **Réel Sûr** | 215 (TN) | 0 (FP) |
| **Réel Vulnérable** | 0 (FN) | 156 (TP) |

## Interprétation

- F1 = 1.0 car patterns synthétiques trop réguliers, pas de bruit
- Le modèle détecte la syntaxe, pas la vulnérabilité (concaténation inline uniquement)
- Train et test issus du même dataset

### Ce que le modèle apprend à détecter
```java
// Vulnérable : détecté
stmt.executeQuery("SELECT * FROM users WHERE id='" + data + "'");

// Sûr : détecté
PreparedStatement pstmt = conn.prepareStatement("SELECT * FROM users WHERE id=?");
pstmt.setString(1, data);

// Vulnérable : non détecté
String query = "SELECT * FROM users WHERE id='" + data + "'";
stmt.executeQuery(query);
```