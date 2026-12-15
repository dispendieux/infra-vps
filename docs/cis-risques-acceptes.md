# Audit CIS Debian 13 : écarts acceptés

L'agent Wazuh audite le serveur avec le référentiel CIS Debian 13 (module SCA).
Le rôle `cis` corrige ce qui a du sens. Ce fichier liste ce que je **choisis de ne pas corriger**, et pourquoi.
Un écart accepté par écrit vaut mieux qu'un écart ignoré.

| Contrôle CIS | Décision | Raison | Mesure compensatoire |
|---|---|---|---|
| Partitions séparées (/tmp, /var, /var/log, /var/log/audit, /home) | Accepté | VPS à disque unique fourni par l'hébergeur ; repartitionner coûte plus que le gain | journald limité à 200 Mo |
| Politiques de mot de passe (longueur, complexité, expiration, historique, faillock) | Non applicable | Aucun compte ne se connecte par mot de passe : SSH n'accepte que les clés | `AuthenticationMethods publickey`, fail2ban |
| sudo sans mot de passe pour l'admin | Accepté (à réduire) | Le compte n'a pas de mot de passe | Clé SSH avec phrase de passe, chaque sudo journalisé dans Wazuh (5402) |
| Mot de passe root verrouillé | Accepté | Seul accès de secours via la console de l'hébergeur | root interdit en SSH, aucune clé autorisée |
| Mot de passe du chargeur de démarrage | Accepté | Seul l'hébergeur a accès à la console | Console accessible uniquement depuis le compte hébergeur |
| Règles d'audit immuables (`-e 2`) | Accepté | Imposerait un redémarrage à chaque changement de règle | Modification des règles elle-même auditée |
| Arrêt du système quand le journal d'audit est plein | Refusé | Couperait le site : la disponibilité prime ici | Rotation des journaux d'audit |
| ufw / iptables | Non applicable | Le pare-feu est nftables (le référentiel en vérifie trois au choix) | Politique par défaut drop, testée en CI |
| rsyslog, systemd-journal-remote | Non applicable | Les journaux partent vers Wazuh, pas vers rsyslog | Agent Wazuh via tunnel WireGuard dédié |
| systemd-timesyncd | Non applicable | L'heure est gérée par chrony | chrony actif |
