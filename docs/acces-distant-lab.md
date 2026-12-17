# Accès distant au lab SOC (road-warrior WireGuard)

But : administrer le lab (interface Proxmox, tableau de bord Wazuh) depuis le
téléphone, où que je sois, **sans ouvrir le lab sur Internet** et **sans jamais
passer par le VPN anonyme** (les deux identités restent séparées).

## Le principe en une image

```
  Téléphone                 VPS du site (yusei-web-01)              ThinkPad (Proxmox)        Lab
  10.98.0.2  ──wg-admin──▶   10.98.0.1                               10.99.0.2
             (UDP 51821)        │  masquerade (NAT)                     │
                                └──wg-soc──▶ 10.99.0.1 ──────────────▶  │ ──▶ Proxmox :8006
                                   (UDP 51820, déjà en place)           │ ──▶ 10.10.0.10:443 (Wazuh)
```

- Le téléphone ouvre un tunnel **wg-admin** vers le VPS (le VPS n'a qu'un port
  UDP de plus qui écoute, invisible sans la bonne clé).
- Le VPS **relaie** vers le lab par le tunnel **wg-soc** déjà existant, en
  **masquant** l'adresse du téléphone : côté lab, tout vient de `10.99.0.1`.
  Du coup on ne touche pas aux `AllowedIPs` stricts de wg-soc (test CI inchangé).
- Le lab, lui, ne peut toujours **rien** ouvrir vers le VPS ni vers le téléphone :
  le relais ne laisse passer que les réponses aux connexions que j'initie.

Pourquoi passer par le VPS et pas par mon VPN anonyme ? Pour ne pas relier mon
identité (ce lab, mon nom) au VPN anonyme. Le VPS porte déjà mon nom de domaine ;
y ajouter l'admin du lab ne révèle rien de neuf.

## 1. Côté VPS — rien à faire à la main

Tout est géré par Ansible (rôle `admin_tunnel`). Il suffit de renseigner la clé
publique du téléphone puis de rejouer le playbook (voir §3).

## 2. Côté téléphone — générer la clé

1. Installer l'appli **WireGuard** (iOS / Android).
2. Créer un tunnel vide → l'appli génère une paire de clés. **La clé privée ne
   quitte jamais le téléphone.**
3. Copier la **clé publique** affichée par l'appli : c'est elle qu'on colle dans
   Ansible (`admin_peer_pubkey`).
4. Compléter la configuration du tunnel ainsi :

```ini
[Interface]
# Clé PRIVÉE générée par l'appli (déjà remplie par l'appli)
Address = 10.98.0.2/32
# Pas de ligne DNS : on accède au lab par son adresse IP, et on ne veut surtout
# pas faire passer le DNS du téléphone dans le tunnel (tunnel partagé).

[Peer]
# Clé PUBLIQUE du VPS (affichée par Ansible à la fin du playbook)
PublicKey = <CLE_PUBLIQUE_DU_VPS>
Endpoint = pf2xgzlj.com:51821
# On ne fait passer dans le tunnel QUE le lab, rien d'autre du trafic du téléphone :
#   - 10.99.0.2  = interface Proxmox (https://10.99.0.2:8006)
#   - 10.10.0.10 = tableau de bord Wazuh (https://10.10.0.10)
AllowedIPs = 10.99.0.2/32, 10.10.0.10/32
PersistentKeepalive = 25
```

## 3. Activer le tunnel (depuis WSL, comme d'habitude)

```bash
cd ~/infra-vps
# Coller la clé publique du téléphone dans group_vars/all.yml :
#   admin_peer_pubkey: "la_cle_publique_du_telephone"
ansible-playbook site.yml --tags admin,firewall
```

À la fin, Ansible affiche la **clé publique du VPS** et l'endpoint : à reporter
dans la config du téléphone (§2).

## 4. Côté ThinkPad — laisser entrer l'admin

Le VPS relaie vers le lab, mais le ThinkPad doit accepter ces connexions
d'administration (il ne laissait passer jusqu'ici que l'agent Wazuh : ports
1514/1515). On ajoute, sur le ThinkPad, dans le `PostUp`/`PostDown` de
`/etc/wireguard/wg-soc.conf` (ou via un script de pare-feu) :

```bash
# Interface Proxmox (sur le ThinkPad lui-même) : https://10.99.0.2:8006
iptables -A INPUT  -i wg-soc -s 10.99.0.1 -p tcp --dport 8006 -j ACCEPT

# Tableau de bord Wazuh (VM derrière le ThinkPad) : https://10.10.0.10
iptables -A FORWARD -i wg-soc -s 10.99.0.1 -d 10.10.0.10 -p tcp --dport 443 -j ACCEPT
iptables -A FORWARD -o wg-soc -d 10.99.0.1 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
# (le masquage vers 10.10.0.0/24 est déjà en place pour l'agent ; sinon :)
# iptables -t nat -A POSTROUTING -s 10.99.0.1 -o vmbr1 -j MASQUERADE
```

> On garde la règle la plus stricte possible : **seule** `10.99.0.1` (le VPS)
> est acceptée, **seuls** les ports 8006 (Proxmox) et 443 (Wazuh) s'ouvrent.
> Tout le reste du lab reste injoignable depuis le tunnel.

## 5. Tester

1. Couper le Wi-Fi du téléphone (vrai test « depuis l'extérieur », en 4G/5G).
2. Activer le tunnel WireGuard dans l'appli.
3. Ouvrir `https://10.99.0.2:8006` → interface Proxmox.
4. Ouvrir `https://10.10.0.10` → tableau de bord Wazuh.
5. Couper le tunnel → les deux adresses redeviennent injoignables.

## Ce que la CI vérifie (et ce qu'elle ne peut pas vérifier)

La CI prouve, côté VPS : le tunnel monte avec la bonne clé, il n'accepte que le
téléphone, le masquage du relais est en place, la clé privée est protégée, et
wg-soc n'a **pas** été élargi au passage.

Elle **ne peut pas** tester le relais de bout en bout : sur le vrai VPS, Docker
impose une politique `FORWARD DROP` et c'est la chaîne `DOCKER-USER` qui tranche.
Le rôle y insère les deux règles qu'il faut (`wg-admin ↔ wg-soc`), mais comme le
conteneur de test de la CI n'installe pas Docker, ce point précis est à
**confirmer sur le vrai VPS** lors du premier essai depuis le téléphone (étape 5).

## Sécurité — rappels

- La clé privée du téléphone reste sur le téléphone ; celle du VPS reste sur le VPS.
- Rien n'est jamais écrit en clair dans un dépôt : seules les clés **publiques**
  figurent dans `group_vars/all.yml`.
- Si le téléphone est perdu : vider `admin_peer_pubkey` et rejouer le playbook
  coupe l'accès immédiatement.
- Ce tunnel est **séparé** du VPN anonyme : aucun lien entre les deux identités.
