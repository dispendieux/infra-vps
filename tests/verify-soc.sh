#!/usr/bin/env bash
# Le runner joue le rôle du ThinkPad : il se connecte au tunnel du « VPS » et fait semblant d'être le SIEM.
# On prouve : 1) le tunnel monte avec la bonne clé, 2) l'agent Wazuh envoie bien ses données dans le tunnel,
# 3) depuis le lab, on ne peut RIEN ouvrir vers le serveur (un lab compromis ne rebondit pas sur le site).
set -euo pipefail
fail() { echo "::error::$*"; exit 1; }
in_vps() { docker exec vps "$@"; }

in_vps systemctl is-active --quiet wg-quick@wg-soc || fail "le tunnel wg-soc n'est pas actif"
in_vps wg show wg-soc listen-port | grep -qx 51820 || fail "wg-soc n'écoute pas sur 51820"
allowed=$(in_vps wg show wg-soc allowed-ips)
if ! grep -q '10.99.0.2/32' <<<"$allowed" || ! grep -q '10.10.0.10/32' <<<"$allowed"; then fail "AllowedIPs inattendues : $allowed"; fi
[ "$(wc -w <<<"$allowed")" -eq 3 ] || fail "le tunnel accepte plus que le ThinkPad et le SIEM : $allowed"
in_vps stat -c '%a' /etc/wireguard/wg-soc.key | grep -qx 600 || fail "clé privée WireGuard trop permissive"
in_vps grep -q PrivateKey /etc/wireguard/wg-soc.conf && fail "clé privée écrite dans la config"
echo "✔ tunnel : actif, limité au ThinkPad et au SIEM, clé privée protégée"

in_vps systemctl is-active --quiet wazuh-agent || fail "l'agent Wazuh n'est pas actif"
in_vps grep -q '<address>10.10.0.10</address>' /var/ossec/etc/ossec.conf || fail "adresse du SIEM absente"
in_vps grep -q '<log_format>journald</log_format>' /var/ossec/etc/ossec.conf || fail "journald non collecté"
# shellcheck disable=SC2016  # ${Status} est un champ de dpkg-query, pas une variable shell
in_vps dpkg-query -W -f='${Status}' wazuh-agent | grep -q '^hold' || fail "version de l'agent non gelée"
echo "✔ agent Wazuh : actif, version gelée, journaux SSH/fail2ban/Caddy collectés"

# Côté « ThinkPad »
vps_pub=$(in_vps sh -c 'wg pubkey < /etc/wireguard/wg-soc.key')
# wg ne lit sa clé que dans un emplacement système (profil AppArmor d'Ubuntu)
sudo install -D -m 600 tests/lab.key /etc/wireguard/lab.key
sudo ip link add wg-lab type wireguard
sudo wg set wg-lab private-key /etc/wireguard/lab.key \
  peer "$vps_pub" endpoint 127.0.0.1:51820 allowed-ips 10.99.0.1/32 persistent-keepalive 5
sudo ip addr add 10.99.0.2/30 dev wg-lab
sudo ip addr add 10.10.0.10/32 dev wg-lab   # le runner se fait passer pour le SIEM
sudo ip link set wg-lab up

# Faux SIEM : on attend que l'agent vienne s'inscrire sur le port 1515, À TRAVERS le tunnel.
timeout 90 nc -l 10.10.0.10 1515 > tests/enroll.bin &
listener=$!
sleep 2
in_vps systemctl restart wazuh-agent
wait "$listener" || true
[ -s tests/enroll.bin ] || fail "l'agent Wazuh n'a rien envoyé au SIEM par le tunnel"
echo "✔ agent → SIEM : l'agent s'est présenté au SIEM à travers le tunnel ($(wc -c < tests/enroll.bin) octets chiffrés)"

hs=$(sudo wg show wg-lab latest-handshakes | awk '{print $2}')
[ "${hs:-0}" -gt 0 ] || fail "pas de poignée de main WireGuard"
echo "✔ tunnel : poignée de main WireGuard réussie"

# Attaque depuis le lab : le serveur ne doit rien accepter qui vienne du tunnel.
if ping -c 2 -W 2 -I wg-lab 10.99.0.1 >/dev/null 2>&1; then fail "le serveur répond au ping venu du lab"; fi
if timeout 5 bash -c 'exec 3<>/dev/tcp/10.99.0.1/22' 2>/dev/null; then fail "SSH joignable depuis le lab"; fi
echo "✔ lab compromis simulé : ni ping ni SSH vers le serveur à travers le tunnel"
