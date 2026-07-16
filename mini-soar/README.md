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

