#!/bin/bash
# Logs in through sshd with certificates from OpenBao, and checks the login UID.
#
# This changes the system's PAM and sshd configuration. It is for the container
# that test-rocky.sh starts. Do not run it anywhere else.
#
#   scripts/test-logins.sh path/to/pam_sshca_loginuid.so
set -euo pipefail
[ -f /.dockerenv ] || { echo "run this in a container" >&2; exit 1; }

module=$1
work=$(mktemp -d)
cd "$work"
passed=0 failed=0

# --- OpenBao, set up as docs/openbao.md says. The jwt login takes a token
# directly, where oidc goes through a browser to get one. What OpenBao does
# with the token is the same.
export BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=test-root HOME=$work
bao server -dev -dev-root-token-id="$BAO_TOKEN" > bao.log 2>&1 &
trap 'kill $(jobs -p) 2> /dev/null' EXIT
for _ in $(seq 50); do bao status > /dev/null 2>&1 && break; sleep 0.2; done

openssl genrsa -out idp.pem 2048 2> /dev/null
openssl rsa -in idp.pem -pubout -out idp.pub 2> /dev/null
bao auth enable -path=oidc jwt
bao write auth/oidc/config jwt_validation_pubkeys=@idp.pub
bao policy write ssh-admin - <<'POLICY'
path "ssh-client/sign/root" {
  capabilities = ["update"]
}
path "ssh-client/sign/root-by-key-id" {
  capabilities = ["update"]
}
path "ssh-client/sign/root-lax" {
  capabilities = ["update"]
}
path "auth/token/create" {
  capabilities = ["update"]
}
POLICY
bao write auth/oidc/role/admin - <<'ROLE'
{
  "role_type": "jwt",
  "bound_audiences": "openbao",
  "user_claim": "sub",
  "claim_mappings": {"preferred_username": "username"},
  "bound_claims": {"groups": ["linux-admins"]},
  "token_policies": "ssh-admin",
  "token_ttl": "1h",
  "token_explicit_max_ttl": "1h"
}
ROLE
# The same, but with a name that people can read in the key ID.
bao write auth/oidc/role/by-email - <<'ROLE'
{
  "role_type": "jwt",
  "bound_audiences": "openbao",
  "user_claim": "email",
  "bound_claims": {"groups": ["linux-admins"]},
  "token_policies": "ssh-admin",
  "token_ttl": "15m"
}
ROLE

accessor=$(bao read -field=accessor sys/auth/oidc)
bao secrets enable -path=ssh-client ssh
bao write ssh-client/config/ca generate_signing_key=true key_type=ed25519
curl -fsS -o ca.pub "$BAO_ADDR/v1/ssh-client/public_key"
for role in root root-lax; do
# The second role lets people ask for extensions, which is a mistake.
[ $role = root ] && allowed="" || allowed=permit-pty
bao write "ssh-client/roles/$role" - <<ROLE
{
  "key_type": "ca",
  "allow_user_certificates": true,
  "allowed_users": "root,deploy",
  "default_user": "root",
  "ttl": "5m",
  "max_ttl": "15m",
  "key_id_format": "{{token_display_name}}",
  "allow_user_key_ids": false,
  "allowed_extensions": "$allowed",
  "default_extensions_template": true,
  "default_extensions": {
    "permit-pty": "",
    "permit-port-forwarding": "",
    "loginuid@example.com": "{{identity.entity.aliases.$accessor.metadata.username}}"
  }
}
ROLE
done

bao write ssh-client/roles/root-by-key-id - <<'ROLE'
{
  "key_type": "ca",
  "allow_user_certificates": true,
  "allowed_users": "root",
  "default_user": "root",
  "ttl": "5m",
  "max_ttl": "15m",
  "key_id_format": "{{token_display_name}}",
  "allow_user_key_ids": false,
  "allowed_extensions": "permit-pty",
  "default_extensions": {"permit-pty": ""}
}
ROLE

base64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

# bao_login ROLE USER [GROUP]: logs in to OpenBao, and prints the token.
bao_login() {
    local now input
    now=$(date +%s)
    input=$(printf '{"alg":"RS256","typ":"JWT"}' | base64url).$(printf \
        '{"sub":"id-%s","aud":"openbao","iat":%s,"exp":%s,"preferred_username":"%s","email":"%s@example.com","groups":["%s"]}' \
        "$2" "$now" "$((now + 300))" "$2" "$2" "${3:-linux-admins}" | base64url)
    BAO_TOKEN='' bao write -field=token auth/oidc/login role="$1" \
        jwt="$input.$(printf %s "$input" | openssl dgst -sha256 -sign idp.pem -binary | base64url)"
}

# sign ROLE NAME TOKEN [PARAMETER...]: makes a key with a certificate from OpenBao.
sign() {
    local role=$1 name=$2 token=$3
    shift 3
    ssh-keygen -q -t ed25519 -N '' -C '' -f "$name"
    BAO_TOKEN=$token bao write -field=signed_key "ssh-client/sign/$role" \
        public_key=@"$name.pub" "$@" > "$name-cert.pub"
}

# --- This machine, set up as README.md says.
for user in alice bob deploy; do useradd --create-home "$user"; done
install -m 755 "$module" /usr/lib64/security/pam_sshca_loginuid.so
install -m 644 ca.pub /etc/ssh/openbao_ca.pub
cp /etc/pam.d/sshd pam.original
grep -q '^session.*pam_loginuid.so' pam.original
rm -f /run/nologin
cat > rsyslog.conf <<CONFIG
module(load="imuxsock")
*.* action(type="omfile" file="$work/syslog")
CONFIG
rsyslogd -n -f "$work/rsyslog.conf" -i "$work/rsyslog.pid" &
for _ in $(seq 50); do [ -S /dev/log ] && break; sleep 0.1; done

# Puts the module in front of pam_loginuid.so, with these arguments.
configure() {
    local line="session [success=1 ignore=ignore default=die] pam_sshca_loginuid.so $*"
    awk -v line="$line" '/^session.*pam_loginuid.so/ { print line } { print }' \
        pam.original > /etc/pam.d/sshd
}
by_key_id="ca=/etc/ssh/openbao_ca.pub prefix=oidc- suffix=@example.com"
by_extension="ca=/etc/ssh/openbao_ca.pub user_from=extension:loginuid@example.com"

ssh-keygen -q -t ed25519 -N '' -f host_key
cat > sshd_config <<CONFIG
Port 2222
HostKey $work/host_key
UsePAM yes
PermitRootLogin prohibit-password
PasswordAuthentication no
TrustedUserCAKeys /etc/ssh/openbao_ca.pub
AuthorizedKeysFile .ssh/authorized_keys
Subsystem sftp internal-sftp
PidFile $work/sshd.pid
CONFIG
/usr/sbin/sshd -f "$work/sshd_config" -E "$work/sshd.log"
echo "[127.0.0.1]:2222 $(cut -d' ' -f1,2 host_key.pub)" > known_hosts

remote() {
    local key=$1 user=$2
    shift 2
    timeout 20 ssh -F none -i "$key" -o IdentitiesOnly=yes -o BatchMode=yes \
        -o UserKnownHostsFile="$work/known_hosts" -p 2222 "$user@127.0.0.1" "$@" 2> ssh.err
}

report() {
    if [ "$2" = "$3" ]; then
        passed=$((passed + 1))
        echo "ok    $1"
    else
        failed=$((failed + 1))
        echo "FAIL  $1: expected '$2' but got '$3'"
        cat ssh.err
        grep pam_sshca_loginuid syslog | tail -n 3
    fi
}
# login NAME KEY USER EXPECTED_LOGINUID [COMMAND]
login() {
    local out
    out=$(remote "$2" "$3" "${5:-cat /proc/self/loginuid}") || out="$out (exit status $?)"
    report "$1" "$4" "$out"
}
# refused NAME KEY USER REASON: the command must not run, the user must be told,
# and the log must say why.
refused() {
    local lines
    rm -f /tmp/ran
    lines=$(wc -l < syslog)
    remote "$2" "$3" 'touch /tmp/ran' > ssh.out || true
    sleep 0.2
    report "$1" "not run" "$([ -e /tmp/ran ] && echo run || echo not run)"
    report "  ... and the user is told" 1 "$(grep -c 'Login refused' ssh.out)"
    report "  ... and the log says why" 1 \
        "$(tail -n "+$((lines + 1))" syslog | grep pam_sshca_loginuid | grep -cF -- "$4")"
}
alice=$(id -u alice) bob=$(id -u bob)
alice_token=$(bao_login admin alice)
sign root alice "$alice_token"
sign root bob "$(bao_login admin bob)"
sign root nobody "$(bao_login admin carol)"
sign root child_ext "$(BAO_TOKEN=$alice_token bao token create -field=token \
    -display-name=oidc-bob@example.com)"
sign root deploy "$alice_token" valid_principals=deploy
email_token=$(bao_login by-email alice)
sign root-by-key-id alice_email "$email_token"
sign root-by-key-id alice_sub "$alice_token"

echo "--- username from an extension"
configure "$by_extension"
login "alice as root" alice root "$alice"
login "is really root" alice root 0 "id -u"
login "bob as root" bob root "$bob"
login "alice with a child token named after bob" child_ext root "$alice"
report "alice gets a terminal" "$alice" \
    "$( (remote alice root -tt cat /proc/self/loginuid || echo failed) | tr -d '\r')"
login "alice as a service account" deploy deploy "$alice"
login "still alice after su" alice root "$alice" "su - bob -c 'cat /proc/self/loginuid'"
login "still alice after sudo" alice root "$alice" "sudo -u bob cat /proc/self/loginuid"
refused "carol, who has no account" nobody root 'there is no user "carol"'
banner() { remote "$1" root -W 127.0.0.1:2222 < /dev/null | head -c 4 | tr -d '\0'; }
report "alice can forward ports" SSH- "$(banner alice)"
report "carol cannot" "" "$(banner nobody)"
get() { rm -f got; echo "get /etc/hostname got" | timeout 20 sftp -q -F none -i "$1" -P 2222 \
    -o BatchMode=yes -o IdentitiesOnly=yes -o UserKnownHostsFile="$work/known_hosts" \
    -b - root@127.0.0.1 > /dev/null 2>&1; [ -e got ] && echo got || echo nothing; }
remote nobody root -tt 'touch /tmp/ran' > ssh.out < /dev/null || true
report "carol cannot use a terminal" "refused, not run" \
    "$(grep -q 'Login refused' ssh.out && echo -n refused), $([ -e /tmp/ran ] && echo run || echo not run)"
report "alice can use sftp" got "$(get alice)"
report "carol cannot" nothing "$(get nobody)"
report "the log says who root was" 1 "$(grep -c \
    "session for \"root\" attributed to \"bob\" (uid $bob), certificate ID " syslog)"

echo "--- username from the key ID"
configure "$by_key_id"
login "alice as root" alice_email root "$alice"
refused "a key ID without the suffix" alice_sub root 'does not start with "oidc-" and end with'
child=$(BAO_TOKEN=$email_token bao token create -field=token \
    -display-name=oidc-bob@example.com)
sign root-by-key-id child "$child"
refused "a child token named after bob" child root '"token-oidc-bob'

echo "--- other ways to log in"
ssh-keygen -q -t ed25519 -N '' -f plain
install -d -m 700 /root/.ssh
cp plain.pub /root/.ssh/authorized_keys
configure "$by_extension"
login "root with a plain key is root" plain root 0
configure "ca=/nonexistent"
login "a missing CA file does not stop plain keys" plain root 0
refused "a missing CA file does stop certificates" alice root "cannot read /nonexistent"
configure "user_from=key_id"
report "leaving out ca= stops everyone" "" "$(remote plain root id -u || true)"
report "  ... and the log says why" 1 "$(grep -c 'ca=/path/to/ca.pub is required' syslog)"

echo "--- forgery"
configure "$by_extension"
# Alice trusts her own CA for her own account, and has it say that she is bob.
ssh-keygen -q -t ed25519 -N '' -f evil_ca
ssh-keygen -q -t ed25519 -N '' -f evil
# "clear", since the ssh-keygen of Rocky 8 does not sort extensions as it should.
ssh-keygen -q -s evil_ca -I oidc-bob@example.com -n alice -V +5m -O clear \
    -O extension:loginuid@example.com=bob evil.pub
install -d -m 700 -o alice -g alice ~alice/.ssh
echo "cert-authority $(cat evil_ca.pub)" > ~alice/.ssh/authorized_keys
login "a certificate from alice's own CA is alice" evil alice "$alice"
report "  ... and it is logged" 1 \
    "$(grep -c 'certificate for "alice" is not from a CA in' syslog)"
# ask ROLE FIELD JSON: asks for a certificate, and prints the whole answer.
ask() {
    BAO_TOKEN=$alice_token bao write -format=json "ssh-client/sign/$1" - 2>&1 <<JSON
{"public_key": "$(cat plain.pub)", "$2": $3}
JSON
}
# asking NAME EXPECTED_TEXT ROLE FIELD JSON
asking() { report "$1" 1 "$( (ask "$3" "$4" "$5" || true) | grep -cF -- "$2")"; }
report "someone who is not in the group" 1 \
    "$( (bao_login admin mallory users 2>&1 || true) | grep -c 'claim "groups" does not match')"
report "a token has a maximum lifetime of an hour" 3600 \
    "$(bao token lookup -field=explicit_max_ttl "$alice_token")"
forged='{"loginuid@example.com": "bob"}'
asking "choosing a key ID" "setting key_id is not allowed" root key_id '"oidc-bob@example.com"'
asking "choosing the extension" "are not on allowed list" root extensions "$forged"
asking "choosing it with a lax role" "are not on allowed list" root-lax extensions "$forged"
asking "any extension at all" "are not on allowed list" root extensions '{"permit-pty": ""}'
report "a login that did not provide the username" 1 "$( (BAO_TOKEN=$email_token \
    bao write ssh-client/sign/root public_key=@plain.pub 2>&1 || true) | grep -c 'could not be rendered')"
# Asking for other extensions drops the default ones, and the name with them.
ask root-lax extensions '{"permit-pty": ""}' > dropped.json
cp plain dropped
sed -n 's/.*"signed_key": "\(.*\)\\n".*/\1/p' dropped.json > dropped-cert.pub
grep -q cert-v01 dropped-cert.pub
cp plain.pub dropped.pub
bao token revoke -mode=path auth/oidc > /dev/null
asking "a token that was revoked" "permission denied" root cert_type '"user"'
# Root trusts another CA, or the CA file was changed since sshd read it.
ssh-keygen -q -t ed25519 -N '' -f other
ssh-keygen -q -s evil_ca -I other -n root,toor -V +5m -O clear \
    -O extension:loginuid@example.com=alice other.pub
echo "cert-authority $(cat evil_ca.pub)" > /root/.ssh/authorized_keys
refused "root with a certificate from another CA" other root \
    'the certificate for "root" is not from a CA in'
# What counts is the UID, not the name. They share a home directory.
useradd --non-unique --uid 0 --gid 0 --no-create-home --home-dir /root toor
refused "another account with UID 0" other toor \
    'the certificate for "toor" is not from a CA in'
rm /root/.ssh/authorized_keys
refused "dropping the extension" dropped root "has no extension"

echo "--- a password that must be changed"
# sshd asks for a new password even if PAM refused the session. The README says
# how to prevent that.
must_change() {
    remote nobody root -tt > ssh.out < <(sleep 2) || true
    grep -q 'Login refused' ssh.out || { echo "not refused"; return; }
    grep -qi 'password has expired' ssh.out ssh.err && echo asked || echo "not asked"
}
echo root:old-Passw0rd-x | chpasswd
chage -d 0 -M 90 root
report "sshd asks for a new one (so the README's advice is needed)" asked "$(must_change)"
chage -d "$(date +%F)" -M -1 root
report "it does not after following the README" "not asked" "$(must_change)"

echo "--- the kernel refuses"
# Without CAP_AUDIT_CONTROL, which Docker does not give out, a login UID can
# only be set once. Started like this, sshd already has one.
kill "$(cat sshd.pid)"
sleep 0.5
(echo 12345 > /proc/self/loginuid; exec /usr/sbin/sshd -f "$work/sshd_config" -E "$work/sshd.log")
refused "a login UID that cannot be changed" alice root "cannot set /proc/self/loginuid"

echo "--- what was logged"
grep -o 'pam_sshca_loginuid.*' syslog | sort -u
echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
