# Architecture — Mini-SOAR

## Vue d'ensemble

Le pipeline suit un flux linéaire en 6 étapes, chaque étape étant un module
Python indépendant et testable séparément.

## Détail des composants

### 1. Source d'alertes (`alert_generator.py`)

Génère des alertes JSON simulées, mélangeant :
- IPs de test neutres (plages TEST-NET, RFC 5737) — 40% des cas
- IPs connues comme malveillantes (nœuds Tor, sources documentées AbuseIPDB) — 60% des cas

**Justification** : ce ratio permet de valider que le moteur de décision distingue
correctement les deux catégories, plutôt que de tout traiter uniformément.

### 2. Parsing (`parser.py`)

Valide et normalise chaque alerte (casse, champs requis, valeurs par défaut).

**Justification du design défensif** : une alerte malformée est ignorée avec un
log de warning plutôt que de faire échouer tout le pipeline — comportement attendu
en environnement réel où les sources de logs ne sont jamais garanties propres.

### 3. Enrichissement (`enrichment.py`)

Appelle deux APIs externes :
- **AbuseIPDB** : score de réputation (0-100), nombre de signalements, statut Tor
- **ip-api.com** : géolocalisation (pays, ville)

**Cache local avec TTL 24h** : évite de ré-interroger une IP déjà vue récemment,
économisant le quota gratuit (1000 req/jour sur AbuseIPDB).

**Gestion d'erreur** : en cas d'échec réseau ou d'API indisponible, l'alerte
continue son parcours avec un score neutre (0) plutôt que de bloquer le pipeline.

### 4. Moteur de décision (`decision_engine.py`)

Calcule un score composite de 0 à 100 :

**Justification des pondérations** :
- Réputation AbuseIPDB (50%) : signal le plus fiable, déjà agrégé par la communauté
- Fréquence des tentatives (30%), normalisée sur un plafond de 50 tentatives : évite
  qu'un grand nombre brut n'écrase le score de réputation
- Statut Tor (20%), binaire : la présence sur le réseau Tor est un signal fort en
  soi, traité comme un bonus plutôt qu'un facteur gradué

**Seuils d'action** :
| Score | Action |
|---|---|
| 0-49 | log_only |
| 50-79 | notify |
| 80-100 | block_ip |

### 5. Action (`actions.py`)

Applique un blocage IP via `iptables`, avec un **mode dry-run activé par défaut**
codé en dur dans le fichier (pas en variable d'environnement, pour éviter toute
activation accidentelle).

### 6. Notification (`notifier.py`)

Envoie un message formaté vers Discord via webhook, uniquement pour les actions
`notify` et `block_ip` — les alertes `log_only` ne génèrent aucune notification,
pour éviter la fatigue d'alerte (alert fatigue), un problème réel en SOC.

### 7. Audit (`audit_logger.py`)

Enregistre chaque décision dans SQLite (`data/logs/audit.db`) : IP, score, action,
succès/échec, mode dry-run, notification envoyée. Indispensable pour la traçabilité
et la justification a posteriori des actions prises par le système.

## Résultats de validation

Sur 60 alertes traitées en test :
- 52 log_only, 7 notify, 1 block_ip, 0 erreur
- L'unique blocage correspond à une IP confirmée comme nœud Tor actif et fortement
  signalé (6400+ signalements AbuseIPDB), validant la cohérence du scoring

## Limites et perspectives

- **Scoring statique** : pondérations fixes définies manuellement, non ajustées
  par apprentissage. Une évolution possible serait d'utiliser du machine learning
  supervisé sur un historique d'incidents confirmés/faux positifs
- **Pas de rollback automatique** : si un blocage s'avère être un faux positif,
  le débocage reste manuel
- **Testé en environnement simulé** : la prochaine étape serait de brancher une
  vraie source (Suricata, Fail2ban) en conditions réelles
