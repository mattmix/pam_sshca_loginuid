# Issuing certificates with OpenBao

Administrators log in to OpenBao with single sign-on, and OpenBao signs their SSH
key for a few minutes. The certificate lets them log in as `root`, and carries
their username in an extension that only OpenBao can set:

```text
identity provider ──preferred_username──▶ OpenBao ──loginuid@example.com──▶ sshd ──▶ login UID
```

Replace `example.com` throughout. The extension can have any name that ends in a
domain of yours. It is not a real address.

Tested with OpenBao 2.7. `scripts/test-logins.sh` does much the same setup, but logs
in with the `jwt` method. Logging in through a browser has not been tested.

## Set up OpenBao

You need to be an OpenBao administrator for this part.

**1. Single sign-on.** Register OpenBao with your identity provider as a client with
the two redirect URIs below. Then:

```sh
bao auth enable oidc

bao write auth/oidc/config \
    oidc_discovery_url="https://idp.example.com/realms/main" \
    oidc_client_id="openbao" \
    oidc_client_secret=@client-secret.txt

bao write auth/oidc/role/ssh-admin - <<'EOT'
{
  "user_claim": "sub",
  "claim_mappings": {"preferred_username": "username"},
  "oidc_scopes": "profile",
  "bound_claims": {"groups": ["linux-admins"]},
  "allowed_redirect_uris": [
    "https://bao.example.com:8200/ui/vault/auth/oidc/oidc/callback",
    "http://localhost:8250/oidc/callback"
  ],
  "token_policies": "ssh-admin",
  "token_ttl": "1h",
  "token_explicit_max_ttl": "1h"
}
EOT
```

- `client-secret.txt` must not end in a newline, which would become part of the
  secret.
- `claim_mappings` copies the username from the provider. Use whichever claim is
  equal to the account name on your servers.
- `bound_claims` limits who may use the role. Without it, everyone your provider
  knows can become `root`. Your provider may need to be told to send `groups`.
- `token_explicit_max_ttl` is how long someone who left the group can go on getting
  certificates. Without it, they could renew their token for weeks, as OpenBao does
  not ask the provider again. To cut someone off at once, log everyone out
  with `bao token revoke -mode=path auth/oidc`. Certificates that were already
  issued work until they expire.

**2. The CA.** OpenBao makes the private key and never shows it:

```sh
bao secrets enable -path=ssh-client ssh
bao write ssh-client/config/ca generate_signing_key=true key_type=ed25519
```

On a server in FIPS mode, use `key_type=ssh-rsa key_bits=4096`.

**3. The role** that decides what is in a certificate:

```sh
accessor=$(bao read -field=accessor sys/auth/oidc)

bao write ssh-client/roles/root - <<EOT
{
  "key_type": "ca",
  "allow_user_certificates": true,
  "allowed_users": "root",
  "default_user": "root",
  "ttl": "5m",
  "max_ttl": "15m",
  "key_id_format": "{{token_display_name}}",
  "allow_user_key_ids": false,
  "allowed_extensions": "",
  "default_extensions_template": true,
  "default_extensions": {
    "permit-pty": "",
    "loginuid@example.com": "{{identity.entity.aliases.$accessor.metadata.username}}"
  }
}
EOT
```

Add `"permit-port-forwarding": ""` and others to `default_extensions` if you need
them. If the provider did not send a username, OpenBao refuses to sign.

Keep `allowed_extensions` empty. Someone who asks for extensions of their own gets
those *in place of* the default ones, and so a certificate without a name. Servers
with this module refuse it, but others may not. This also means that the `bao ssh`
command, which asks for its own, does not work with this role.

**4. The policy** that lets administrators use it:

```sh
bao policy write ssh-admin - <<'EOT'
path "ssh-client/sign/root" {
  capabilities = ["update"]
}
EOT
```

## Set up each server

```sh
curl -fsS -o /etc/ssh/openbao_ca.pub https://bao.example.com:8200/v1/ssh-client/public_key
chmod 644 /etc/ssh/openbao_ca.pub
```

This needs no token, as the key is public. It must come over a connection you
trust, since whoever has the private half of a key in this file can be `root`.

Then follow [the README](../README.md#install), with this in `/etc/pam.d/sshd`:

```text
session  [success=1 ignore=ignore default=die]  pam_sshca_loginuid.so ca=/etc/ssh/openbao_ca.pub user_from=extension:loginuid@example.com
session  required                               pam_loginuid.so
```

## Log in

```sh
bao login -method=oidc role=ssh-admin

bao write -field=signed_key ssh-client/sign/root \
    public_key=@$HOME/.ssh/id_ed25519.pub > ~/.ssh/id_ed25519-cert.pub

ssh root@server
```

`ssh` finds the certificate because of its name. Look inside it with:

```sh
ssh-keygen -L -f ~/.ssh/id_ed25519-cert.pub
```

The username is shown in hexadecimal, as `ssh-keygen` does not know the extension:

```text
loginuid@example.com UNKNOWN OPTION: 00000005616c696365 (len 9)
```

## Keep the name trustworthy

- **`allowed_extensions` must be empty.** If it is `*` or includes the username
  extension, anyone who may sign can choose a name.
- **Users must not be able to change the claim** at the identity provider. Some let
  people edit their own `preferred_username`. In Keycloak this is the "Edit
  username" setting of the realm, which is off by default.
- **`allow_user_key_ids` should stay false.** With `user_from=key_id` it must, and
  otherwise it keeps the key ID in sshd's log honest.
- **No other role or mount may sign with this CA** without the same care. The module
  cannot see which role was used. Give host certificates and other uses a CA of their
  own.
- **Whoever administers OpenBao can be anyone.** They can change roles, users and
  policies. Turn on OpenBao's own audit log, which records every signature.

## With the key ID instead

You can do without the extension if the display name that OpenBao gives a login has
the username in it. It is the path of the login method, a dash, and the
`user_claim`. With `"user_claim": "email"` and `"key_id_format":
"{{token_display_name}}"`, the key ID is `oidc-alice@example.com`, so:

```text
pam_sshca_loginuid.so ca=/etc/ssh/openbao_ca.pub prefix=oidc- suffix=@example.com
```

The extension is better, for two reasons:

- Tokens made with `bao token create` have a display name of their own, so their
  certificates are refused. They do work with the extension, which comes from the
  identity behind the token.
- The path and the name run together. If there is also a login method at `oidc-x`,
  its user `y` and the user `x-y` of `oidc` look the same. Always set `prefix`,
  and do not have paths that start with each other.

## Replace the CA

`openbao_ca.pub` can hold several keys, one per line. Add the new key on every
server, then switch OpenBao over. Wait until the last certificate from the old key
has expired, and a few minutes more for logins under way, and remove the old key.
sshd and the module read the file at each login.
