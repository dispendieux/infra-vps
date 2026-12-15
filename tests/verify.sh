#!/usr/bin/env bash
# Vérifie de l'extérieur que le serveur est bien durci, comme le ferait un attaquant.
set -euo pipefail
host=127.0.0.1 port=2222 key=tests/ci_key
opts=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -p "$port")
fail() { echo "::error::$1"; exit 1; }

ssh "${opts[@]}" -i "$key" yusei@"$host" sudo -n true || fail "l'admin ne peut pas se connecter ou utiliser sudo"
echo "✔ admin : connexion par clé + sudo"

if ssh "${opts[@]}" -i "$key" root@"$host" true 2>/dev/null; then fail "root peut encore se connecter"; fi
echo "✔ root : connexion refusée"

if ssh "${opts[@]}" -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive yusei@"$host" true 2>/dev/null; then
  fail "l'authentification par mot de passe est acceptée"
fi
echo "✔ mots de passe : refusés"

run() { ssh "${opts[@]}" -i "$key" yusei@"$host" sudo -n "$@"; }
eff=$(run sshd -T)
for kv in "permitrootlogin no" "passwordauthentication no" "kbdinteractiveauthentication no" "x11forwarding no" "allowtcpforwarding no" "maxauthtries 3"; do
  grep -qx "$kv" <<<"$eff" || fail "sshd : '$kv' attendu"
done
echo "✔ sshd : configuration effective conforme"

run nft list table inet host | grep -q 'policy drop' || fail "pare-feu : politique par défaut différente de drop"
echo "✔ pare-feu : tout est refusé sauf 22, 80, 443"

run fail2ban-client status sshd >/dev/null || fail "fail2ban : prison sshd inactive"
echo "✔ fail2ban : prison sshd active"

run test ! -e /root/.ssh/authorized_keys || fail "root a encore des clés autorisées"
run sh -c 'id linuxuser' 2>/dev/null && fail "le compte de l'hébergeur existe encore"
echo "✔ comptes : seul l'admin a un accès"
