# Réunions

| Date | Format | Contenu | Objectif suivant |
|------|--------|---------|-----------------|
| 13 janvier | Présentiel | Présentation du sujet | — |
| 27 janvier | Distanciel | Récupération de nouveaux articles | — |
| 12 février | Présentiel | Présentation de l'avancement de l'état de l'art — Définition de l'objectif : concevoir un LLM pour détecter des injections SQL dans du code | Trouver un dataset |
| 18 février | Présentiel | Présentation de 4 types de datasets (SQL pur, SQL+XSS, Juliet, dataset multi-langages) — Choix de **Juliet**, resserré sur SQLi → Java → `java.sql` | Entraîner le LLM |
| 12 mars | Présentiel | Présentation d'un POC : fine-tuning de **CodeBERT** — Résultat : détection parfaite sur Juliet mais très limité hors dataset (apprentissage de patterns) | Entraînement véritable avec pipeline 3 modèles : M1 (détection booléenne de faille), M2 (localisation), M3 (suggestion de fix) |
| 2 avril | Présentiel | À définir | — |
