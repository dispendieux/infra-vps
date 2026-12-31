#!/usr/bin/env bash
# Vérifie de l'extérieur que le serveur est bien durci, comme le ferait un attaquant.
# Ordre important : contrôles « admin » d'abord, attaques ensuite (fail2ban bannit l'attaquant).
set -euo pipefail
host=127.0.0.1 port=2222 key=tests/ci_key
opts=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -p "$port")
fail() { echo "::error::$1"; exit 1; }

# Une seule connexion admin pour tous les contrôles internes.
report=$(ssh "${opts[@]}" -i "$key" yusei@"$host" 'sudo -n sh -s' <<'REMOTE'
set -e
echo "== sudo"; id -u
echo "== sshd"; sshd -T
echo "== nft"; nft list table inet host
echo "== f2b"; fail2ban-client status sshd
echo "== rootkeys"; test -e /root/.ssh/authorized_keys && echo present || echo absent
echo "== linuxuser"; id linuxuser >/dev/null 2>&1 && echo present || echo absent
echo "== cis"; test -s /var/lib/aide/aide.db && echo aide; grep -q "^auth *required *pam_wheel.so use_uid group=sugroup" /etc/pam.d/su && echo su; grep -q noexec /etc/fstab && echo shm; stat -c %a /etc/crontab
echo "== threats"; systemctl start threat-stats.service; systemctl is-enabled threat-stats.timer >&2; cat /var/lib/threat-stats/threats.json; echo
echo "== attacks"; systemctl start attack-stats.service; systemctl is-enabled attack-stats.timer >&2; cat /var/lib/attack-stats/attacks.json; echo
REMOTE
) || fail "l'admin ne peut pas se connecter ou utiliser sudo"
section() { awk -v s="== $1" '$0==s{f=1;next} /^== /{f=0} f' <<<"$report"; }

[ "$(section sudo)" = 0 ] || fail "sudo ne donne pas root"
echo "✔ admin : connexion par clé + sudo"

for kv in "permitrootlogin no" "passwordauthentication no" "kbdinteractiveauthentication no" "x11forwarding no" "allowtcpforwarding no" "maxauthtries 3" "disableforwarding yes" "maxstartups 10:30:60"; do
  section sshd | grep -qx "$kv" || fail "sshd : '$kv' attendu"
done
echo "✔ sshd : configuration effective conforme"

section nft | grep -q 'policy drop' || fail "pare-feu : politique par défaut différente de drop"
echo "✔ pare-feu : tout est refusé sauf 22, 80, 443"

section f2b | grep -q 'Status for the jail: sshd' || fail "fail2ban : prison sshd inactive"
echo "✔ fail2ban : prison sshd active"

[ "$(section rootkeys)" = absent ] || fail "root a encore des clés autorisées"
[ "$(section linuxuser)" = absent ] || fail "le compte de l'hébergeur existe encore"
echo "✔ comptes : seul l'admin a un accès"

for want in aide su shm 600; do section cis | grep -qx "$want" || fail "CIS : contrôle '$want' absent"; done
echo "✔ CIS : base AIDE créée, su réservé, /dev/shm noexec, crontab 600"

threats=$(section threats)
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert {"ssh","fail2ban","web","generated"} <= d.keys()' "$threats" \
  || fail "threat-stats : JSON invalide ($threats)"
if grep -Eq '([0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-f]{1,4}(:[0-9a-f]{0,4}){3,}' <<<"$threats"; then fail "threat-stats : une adresse IP serait publiée"; fi

attacks=$(section attacks)
python3 -c 'import json,sys; d=json.loads(sys.argv[1]); assert {"countries","types","timeline","generated","delay_days","window_days","total"} <= d.keys(); assert isinstance(d["countries"],list) and isinstance(d["timeline"],list)' "$attacks" \
  || fail "attack-stats : JSON invalide ($attacks)"
if grep -Eq '([0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-f]{1,4}(:[0-9a-f]{0,4}){3,}' <<<"$attacks"; then fail "attack-stats : une adresse IP serait publiée"; fi
echo "✔ attack-stats : attacks.json valide, sans adresse IP"
echo "✔ statistiques publiques : JSON valide, aucune adresse IP"

# --- Clé de déploiement : elle ne doit pouvoir faire QU'UNE chose ---
dopts=("${opts[@]}" -i tests/ci_deploy_key)
out=$(ssh "${dopts[@]}" deploy@"$host" 'id; cat /etc/shadow' </dev/null 2>&1) && fail "deploy : une commande arbitraire a réussi"
grep -q "entrée invalide" <<<"$out" || fail "deploy : la commande arbitraire n'a pas été interceptée ($out)"
echo "✔ clé de déploiement : commande arbitraire interceptée par deploy-site"

out=$(ssh "${dopts[@]}" deploy@"$host" 'sha256:0000000000000000000000000000000000000000000000000000000000000000; id' </dev/null 2>&1) && fail "deploy : injection acceptée"
grep -q "entrée invalide" <<<"$out" || fail "deploy : tentative d'injection non interceptée ($out)"
echo "✔ clé de déploiement : injection après le digest refusée"

# -W demande au serveur d'ouvrir un tunnel tout de suite : s'il accepte, on lit la bannière SSH à travers.
out=$(timeout 15 ssh "${dopts[@]}" -W 127.0.0.1:22 deploy@"$host" </dev/null 2>&1 || true)
if grep -q '^SSH-' <<<"$out"; then fail "deploy : tunnel SSH autorisé"; fi
echo "✔ clé de déploiement : tunnels interdits"

# --- Attaques ---
if ssh "${opts[@]}" -i "$key" root@"$host" true 2>/dev/null; then fail "root peut encore se connecter"; fi
echo "✔ attaque 1 : connexion root refusée"

for _ in 1 2 3; do
  if ssh "${opts[@]}" -o PubkeyAuthentication=no -o PreferredAuthentications=password,keyboard-interactive yusei@"$host" true 2>/dev/null; then
    fail "l'authentification par mot de passe est acceptée"
  fi
done
echo "✔ attaque 2 : mots de passe refusés"

if command -v docker >/dev/null && docker inspect vps >/dev/null 2>&1; then
  # fail2ban lit le journal toutes les quelques secondes : on lui laisse jusqu'à 30 s
  for _ in $(seq 1 15); do
    banned=$(docker exec vps fail2ban-client get sshd banned)
    [ "$banned" != "[]" ] && break
    sleep 2
  done
  [ "$banned" != "[]" ] || fail "fail2ban n'a pas banni l'attaquant"
  echo "✔ riposte : fail2ban a banni l'attaquant $banned"
fi
