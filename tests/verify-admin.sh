#!/usr/bin/env bash
# Tunnel d'administration à distance (road-warrior). On prouve côté serveur :
# 1) le tunnel monte avec la bonne clé, 2) il n'accepte QUE le téléphone,
# 3) le masquage (NAT) du relais vers le lab est en place, 4) la clé privée est protégée,
# 5) wg-soc n'a pas été élargi au passage (ses AllowedIPs restent au ThinkPad + SIEM).
# Le relais effectif téléphone -> lab dépend de Docker (chaîne DOCKER-USER) : non testable
# ici (le tag docker est sauté en CI), à vérifier sur le vrai VPS.
set -euo pipefail
fail() { echo "::error::$*"; exit 1; }
in_vps() { docker exec vps "$@"; }

in_vps systemctl is-active --quiet wg-quick@wg-admin || fail "le tunnel wg-admin n'est pas actif"
in_vps wg show wg-admin listen-port | grep -qx 51821 || fail "wg-admin n'écoute pas sur 51821"
allowed=$(in_vps wg show wg-admin allowed-ips)
grep -q '10.98.0.2/32' <<<"$allowed" || fail "AllowedIPs inattendues : $allowed"
[ "$(wc -w <<<"$allowed")" -eq 2 ] || fail "le tunnel admin accepte plus que le téléphone : $allowed"
in_vps stat -c '%a' /etc/wireguard/wg-admin.key | grep -qx 600 || fail "clé privée WireGuard trop permissive"
in_vps grep -q PrivateKey /etc/wireguard/wg-admin.conf && fail "clé privée écrite dans la config"
echo "✔ tunnel admin : actif, limité au téléphone, clé privée protégée"

# Masquage du relais : le lab ne doit voir que le serveur, jamais le téléphone.
nat=$(in_vps nft list table ip wgadmin)
grep -q 'masquerade' <<<"$nat" || fail "règle de masquage absente"
grep -q '10.98.0.0/24' <<<"$nat" || fail "le masquage ne vise pas le sous-réseau du téléphone"
grep -q 'oifname "wg-soc"' <<<"$nat" || fail "le masquage ne vise pas la sortie vers le lab"
in_vps sh -c 'sysctl -n net.ipv4.ip_forward' | grep -qx 1 || fail "le relais (ip_forward) n'est pas activé"
echo "✔ relais : masquage vers le lab en place, le lab ne verra que le serveur"

# wg-soc ne doit pas avoir été élargi : toujours exactement ThinkPad + SIEM.
soc=$(in_vps wg show wg-soc allowed-ips)
[ "$(wc -w <<<"$soc")" -eq 3 ] || fail "wg-soc a été élargi par erreur : $soc"
echo "✔ wg-soc intact : toujours limité au ThinkPad et au SIEM"
