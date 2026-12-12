# pam_sshca_loginuid

Let administrators log in over SSH directly as `root`, and still see in the
audit log who each of them was.

Linux keeps a *login UID* (`auid`) for every process. It is set once at login,
inherited by everything the session starts, and recorded with every audit event.
Normally it is the UID of the account that was logged in to, which for `root`
says nothing. This PAM module sets it to the UID of the person named in their
SSH client certificate instead:

```text
$ ssh root@server                      # with a certificate issued to alice
# id -u
0
# cat /proc/self/loginuid
1000                                   # alice
```

The certificates can come from any SSH CA. [docs/openbao.md](docs/openbao.md)
shows how to issue short-lived ones with OpenBao and single sign-on.

## Requirements

- `sshd` with `UsePAM yes`. Tested on Rocky Linux 8, 9 and 10.
- Every administrator has an account on the server, local or from a directory
  such as SSSD, with the name that is in the certificate. They do not need to be
  able to log in to it. Names and UIDs must each belong to one person, and not be
  reused. Watch out for a local account with the same name as one in the
  directory: the system picks one of them, and so does this module.
- A kernel with auditing, and not a container in a user namespace.

## Install

Keep a root shell open until you have seen a new login work. A mistake can lock
you out.

**1. Install the module.** Download the RPM for your release and processor from
[Releases](https://github.com/mattmix/pam_sshca_loginuid/releases), and
`SHA256SUMS` with it. The packages are not signed.

```sh
rpm=pam_sshca_loginuid-0.1.0-1.el9.x86_64.rpm
grep -F "  $rpm" SHA256SUMS | sha256sum --check && dnf install "./$rpm"
```

Or build it yourself, on the oldest release you deploy to:

```sh
dnf install cargo gcc git pam-devel
cargo build --release --locked
install -m 755 target/release/libpam_sshca_loginuid.so \
    /usr/lib64/security/pam_sshca_loginuid.so
restorecon /usr/lib64/security/pam_sshca_loginuid.so
```

Installing it changes nothing yet. **To remove it later, first take its line out of
`/etc/pam.d/sshd`.** With the line there but not the module, nobody can log in over
SSH.

**2. Tell sshd to trust your CA,** in `/etc/ssh/sshd_config.d/10-ssh-ca.conf`, or
in `/etc/ssh/sshd_config` on Rocky 8:

```text
TrustedUserCAKeys /etc/ssh/openbao_ca.pub
PermitRootLogin prohibit-password
```

Then check the file and load it:

```sh
sshd -t && systemctl reload sshd
```

**Make sure that `root` never has to change its password at login,** nor any other
account that people log in to with a certificate:

```sh
chage -d "$(date +%F)" -M -1 root    # not marked for a change, and never expires
chage -l root
```

When a password must be changed, sshd asks for a new one *even if PAM refused the
session*. Someone whom this module turned away could then set the password. It does
not matter why it must be changed: it has expired, `passwd --expire` or `chage -d 0`
was used, or a directory says so. `chage` only deals with local accounts, so check
the password policy of the directory for others.

**3. Add the module** to the lines that are already in `/etc/pam.d/sshd`, just
before the one with `pam_loginuid.so`, which stays:

```text
session  [success=1 ignore=ignore default=die]  pam_sshca_loginuid.so ca=/etc/ssh/openbao_ca.pub user_from=extension:loginuid@example.com
session  required                               pam_loginuid.so
```

`success=1` skips `pam_loginuid.so`, which would otherwise set the login UID back
to that of `root`. If you use its `require_auditd` option, note that this skips that
check too: certificate logins will work while `auditd` is not running.

**4. Check it** with a new login:

```sh
ssh root@server cat /proc/self/loginuid
```

## Options

| Option                     | Meaning                                                                                |
|----------------------------|----------------------------------------------------------------------------------------|
| `ca=FILE`                  | Required. Public keys of your CAs. The same file as `TrustedUserCAKeys`, with one key per line. |
| `user_from=key_id`         | The username is in the key ID. This is the default.                                    |
| `user_from=extension:NAME` | The username is in the extension `NAME`.                                               |
| `prefix=TEXT`              | Text that must come before the username, and is removed.                               |
| `suffix=TEXT`              | Text that must come after the username, and is removed.                                |

With `prefix=oidc- suffix=@example.com`, the key ID `oidc-alice@example.com` is
`alice`, and `token-alice@example.com` is refused.

## What happens when

| Login                                            | Result                                                   |
|--------------------------------------------------|----------------------------------------------------------|
| Certificate from a CA in `ca=`, user is known    | The login UID is that user's. This is logged.            |
| Certificate from a CA in `ca=`, anything else    | Refused, and the reason is logged.                       |
| Certificate or CA file that cannot be read       | Refused, and the reason is logged.                       |
| Certificate from another CA, account has UID 0   | Refused, and the reason is logged.                       |
| Certificate from another CA, any other account   | Left to `pam_loginuid.so`. A warning is logged.          |
| Plain key, password, and so on                   | Left to `pam_loginuid.so`.                               |

If sshd is set up to ask for two certificates, one from a CA in `ca=` is enough, and
the user is taken from that one. If both are, they must name the same user.

"Anything else" includes a user with no account, a user with UID 0, a missing
name, and a kernel that does not allow the change. So if accounts come from a
directory that is down, certificate logins may fail. Keep another way in, such as a
key in a safe.

To find out why a login was refused:

```sh
journalctl -t sshd -t sshd-session -g pam_sshca_loginuid
```

## Limits

**This is for accountability, not containment.** Someone who is `root` can avoid it
if they want to:

- `root` can normally change its own login UID. Prevent that with
  `--loginuid-immutable` in the audit rules, as in
  `/usr/share/audit/sample-rules/11-loginuid.rules`.
- What systemd or cron starts does not belong to a login session. A command run with
  `systemd-run` or `at` has no login UID, or another one. You can still see who
  ran `systemd-run`, if you record commands as shown below.
- `root` can add keys to `/root/.ssh/authorized_keys` and come back without a
  certificate. To rule that out, and all other keys with it, use this in
  `sshd_config`:

  ```text
  Match User root
      AuthorizedKeysFile none
      AuthorizedKeysCommand none
  ```

  Check the result with `sshd -T -C user=root`, and reload sshd.

- `root` can stop auditing. Send the log to another machine.

**The certificate is only as good as the CA.** Whoever can choose the name in a
certificate can act as someone else. See [docs/openbao.md](docs/openbao.md#keep-the-name-trustworthy).

**Only CAs in `ca=` count,** because sshd accepts others too: any user can put a
`cert-authority` line in their own `authorized_keys`, log in to their own account
with a certificate that they signed, and have it say that they are someone else.
The module leaves the rest to sshd, such as checking the signature.

**The certificate must list its extensions in order,** as the format requires.
OpenBao does this. `ssh-keygen` from OpenSSH 8.0, on Rocky 8, does not if you add
an extension of your own, and such a certificate is refused.

**A certificate that expires does not end the session** that it started.

## Use it in the audit log

To record the programs that people start as `root`, put this in
`/etc/audit/rules.d/root-commands.rules`:

```text
-a always,exit -F arch=b64 -S execve,execveat -F euid=0 -F auid>=1000 -F auid!=unset -k root-commands
-a always,exit -F arch=b32 -S execve,execveat -F euid=0 -F auid>=1000 -F auid!=unset -k root-commands
```

This covers people with a UID of 1000 or more. It records programs, not what
happens inside them, so it misses what a shell does by itself, such as `echo x >
file`. Add rules for the files that matter to you.

Load it with `augenrules --load`. Then, to see what alice did:

```sh
ausearch --interpret --loginuid alice --key root-commands
```

## Test

With Docker or OrbStack, from any machine:

```sh
scripts/test-rocky.sh
```

On each release this logs in through the real sshd with certificates from a real
OpenBao, and checks the login UID. It also tries to forge an identity in several
ways.

Not tested yet: SELinux in enforcing mode, a running `auditd` with the rules above,
accounts from SSSD, and single sign-on through a browser. The first two do not work
in a container.

## Release

Set the version in `Cargo.toml`, run `cargo check` to update `Cargo.lock`, commit,
and push a tag with the same version:

```sh
git tag v0.1.0
git push origin v0.1.0
```

GitHub then runs the tests, builds an RPM for each Rocky Linux release on x86-64 and
ARM, logs in with the module from each of them, and publishes them if all of that
worked. To build the packages for your own processor, in `dist/rpm/`, run
`scripts/build-rpm.sh`.

The module is written with [pam-stack](https://github.com/mattmix/pam-stack).

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or
the [MIT license](LICENSE-MIT), at your option.
