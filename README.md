# Mini-SOAR — Automatisation de réponse aux incidents

Pipeline de sécurité automatisé qui lit des alertes, les enrichit avec des données
de réputation IP, applique une logique de décision pondérée, puis déclenche une
action (blocage, notification, ou log) — le tout tracé dans un audit log.

## Contexte

Projet réalisé en stage, dans la continuité d'un PFA sur la supervision de sécurité
(pfSense + Wazuh). Ce projet explore un axe complémentaire : l'automatisation de la
réponse (SOAR), une compétence rare chez les profils juniors en cybersécurité.

## Architecture

Voir [docs/architecture.md](docs/architecture.md) pour le schéma complet et les
choix techniques justifiés.

## Fonctionnalités

- **Génération d'alertes simulées** (mélange IPs légitimes / connues malveillantes)
- **Enrichissement** via l'API AbuseIPDB (réputation IP) + géolocalisation
- **Cache local** avec TTL 24h pour économiser le quota API
- **Scoring pondéré** combinant réputation, fréquence d'attaque, et statut Tor
- **Actions automatiques** : log / notification Discord / blocage IP (mode dry-run par défaut)
- **Audit trail** complet dans SQLite pour la traçabilité

## Utilisation

```bash
python src/alert_generator.py    # génère des alertes simulées
python src/pipeline.py           # lance le pipeline complet
pytest tests/ -v                 # lance les tests unitaires
```

## Résultats de validation

Sur un lot de 60 alertes traitées :

| Action | Nombre |
|---|---|
| log_only | 52 |
| notify | 7 |
| block_ip | 1 |
| erreurs | 0 |

L'unique alerte `block_ip` correspondait à `185.220.101.45`, un nœud de sortie Tor
signalé plus de 6000 fois sur AbuseIPDB — validant la pertinence du scoring.

## Limites connues

- Scoring linéaire à pondérations fixes (pas de machine learning)
- Pas de gestion de rollback automatique en cas de faux positif de blocage
- Testé sur des alertes simulées, pas encore sur un flux IDS réel en production
- Mode dry-run recommandé en permanence hors environnement de test contrôlé

## Pistes d'amélioration

- Intégration à un vrai IDS (Suricata, Fail2ban) en source d'alertes
- Mini-dashboard de consultation de l'audit log
- Ajustement dynamique des seuils par apprentissage sur historique

