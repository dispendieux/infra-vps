# infra-vps

Le serveur qui héberge mon [portfolio](https://github.com/dispendieux/portfolio-site), décrit **entièrement en code** avec Ansible.
Si le VPS disparaît demain, une commande le reconstruit à l'identique, déjà durci.

> Quinze minutes après sa création, la console du VPS défilait déjà de lignes `[UFW BLOCK]` :
> des robots du monde entier testaient ses ports. Tout serveur public est attaqué dès sa naissance.
> Ce dépôt est ma réponse.

## Ce que fait le playbook

| Rôle | Protection | Pourquoi |
|---|---|---|
| `base` | Mises à jour de sécurité automatiques (redémarrage à 4 h 30 si besoin), journaux persistants, auditd, retrait de `ufw`/`telnet` | Une faille corrigée ne sert à rien si le correctif n'est pas installé |
| `admin_user` | Compte `yusei` **sans mot de passe**, clé ed25519 uniquement, suppression du compte créé par l'hébergeur | On ne peut pas voler un mot de passe qui n'existe pas |
| `ssh` | root interdit, `AllowUsers`, clé obligatoire, 3 essais max, pas de tunnels, algorithmes post-quantiques (ML-KEM) en tête | SSH est la porte d'entrée n° 1 des attaques automatisées |
| `sysctl` | Anti-usurpation (rp_filter), SYN cookies, pas de redirections ICMP, `kptr_restrict`, `ptrace_scope`, BPF restreint | Réduire ce qu'un attaquant peut apprendre ou détourner du noyau |
| `firewall` | nftables : **tout est refusé** sauf 22, 80, 443 ; SSH limité à 10 connexions/min par IP ; table dédiée qui ne casse pas celles de Docker | Moins de portes ouvertes = moins de surface d'attaque |
| `fail2ban` | Bannissement après 3 échecs, durée qui double à chaque récidive (jusqu'à 1 semaine) | Décourager le bruteforce même avec un mot de passe inexistant |
| `docker` | Clé APT **vérifiée par empreinte** avant installation, `no-new-privileges`, `icc: false`, `live-restore`, journaux limités | Ne pas faire confiance aveuglément à un téléchargement |
| `deploy` | Utilisateur `deploy` dont la clé ne peut lancer **qu'une seule commande** (`deploy-site`) : pas de shell, pas de tunnel. Le script vérifie la **signature cosign** et le **SBOM signé** de l'image avant de la lancer, puis revient à la version précédente si le site ne répond pas | Si la clé de la CI fuit, l'attaquant ne peut que redéployer une image que j'ai moi-même signée |
| `site` | Caddy en frontal (HTTPS automatique, HTTP/3) + conteneur du site en lecture seule, sans capacités, limité en RAM/CPU/PIDs, image **épinglée par digest** | Même compromis, le conteneur ne peut presque rien faire |

### Choix assumés

- **Pas de changement de port SSH** : c'est de l'obscurité, pas de la sécurité. La vraie protection, c'est l'absence de mot de passe + fail2ban + la limite nftables.
- **`sudo` sans mot de passe** pour l'admin : le compte n'a pas de mot de passe du tout. La sécurité repose sur la clé et sa passphrase, et Ansible peut tourner sans saisie.
- **Zéro collection Ansible** : uniquement `ansible.builtin`. Moins de dépendances = moins de risques de chaîne d'approvisionnement.
- **Ansible installé avec empreintes** (`--require-hashes`) : un paquet modifié sur PyPI serait refusé.
- **On ferme l'ancienne porte en dernier** : le playbook crée l'admin, **teste** qu'il peut se connecter et utiliser sudo, et seulement ensuite retire l'accès root.

## Comment c'est testé

À chaque push, la CI :

1. passe le dépôt dans [secure-pipeline](https://github.com/dispendieux/secure-pipeline) (secrets, SAST, IaC, politiques) ;
2. vérifie la syntaxe et lance `ansible-lint` avec le profil le plus strict (`production`) ;
3. démarre un **faux VPS Debian 13** jetable (systemd + SSH), y applique le playbook en root comme sur un serveur neuf, puis une **deuxième fois** pour prouver qu'il ne change plus rien (idempotence) ;
4. attaque le résultat de l'extérieur avec [`tests/verify.sh`](tests/verify.sh) : root refusé, mots de passe refusés, `sshd -T` conforme, pare-feu en `drop`, fail2ban qui bannit l'attaquant, clé de déploiement incapable d'exécuter autre chose que `deploy-site` (même par injection).

Les rôles `docker`, `sysctl` et `auditd` touchent au noyau partagé du runner : ils sont validés sur le vrai VPS.

## Utilisation

Depuis Linux, macOS ou WSL :

```bash
python3 -m venv .venv && .venv/bin/pip install --no-deps --require-hashes -r requirements.txt
cp inventory/hosts.example.yml inventory/hosts.yml   # puis y mettre l'IP du VPS
eval "$(ssh-agent -s)" && ssh-add ~/.ssh/yusei-web    # la passphrase n'est demandée qu'une fois

.venv/bin/ansible-playbook site.yml -e ansible_user=root   # premier passage sur un VPS neuf
.venv/bin/ansible-playbook site.yml                        # tous les suivants
```

`inventory/hosts.yml` est ignoré par git : l'adresse du serveur ne vit pas dans le dépôt.

## Chaîne de livraison du site

```
push sur portfolio-site
  → secure-pipeline (secrets, SAST, dépendances, politiques)
  → build + tests de sécurité du conteneur
  → publication sur ghcr.io, signature cosign sans clé + SBOM CycloneDX signé
  → ssh deploy@vps <digest>   (jeton GitHub éphémère passé sur l'entrée standard)
       → deploy-site : signature OK ? SBOM OK ? → lancement → contrôle de santé → sinon retour arrière
  → OWASP ZAP attaque le site en ligne
```

Le serveur ne garde **aucun identifiant** du registre : le jeton utilisé pour tirer l'image expire à la fin du job GitHub.

## Prochaines étapes

- Agent Wazuh relié au SOC de mon homelab via mon VPN
