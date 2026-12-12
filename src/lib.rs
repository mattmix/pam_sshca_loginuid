//! Sets the audit login UID from the username in an SSH client certificate.
//!
//! See the README for how to install it, and `docs/openbao.md` for how to
//! issue certificates that it understands.

mod account;
mod identity;
mod loginuid;

use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use pam_stack::prelude::*;

use identity::{Finding, Rule, Source};

/// Where sshd says how the user authenticated.
const AUTH_INFO: &str = "SSH_AUTH_INFO_0";

struct SshcaLoginuid {
    ca: PathBuf,
    rule: Rule,
}

impl PamModule for SshcaLoginuid {
    fn new(args: &Args) -> Result<Self> {
        let with_value = ["ca", "user_from", "prefix", "suffix"];
        args.allow_only(&[&with_value[..], &["debug"]].concat())?;
        // Without this, a `prefix` whose value got lost would mean "any prefix".
        if let Some(name) = with_value.iter().find(|name| args.has(name)) {
            return Err(ErrorCode::ServiceErr.because(format!("{name} needs a value")));
        }
        // Only the last one would count, which is easy to get wrong with `ca`.
        if let Some(name) = with_value
            .iter()
            .find(|name| args.get_all(name).count() > 1)
        {
            return Err(ErrorCode::ServiceErr.because(format!("{name}= is there twice")));
        }

        // There is no default, as nothing would show that it is missing.
        let ca = PathBuf::from(args.get("ca").unwrap_or_default());
        if !ca.is_absolute() {
            return Err(ErrorCode::ServiceErr.because("ca=/path/to/ca.pub is required"));
        }
        let source = Source::parse(args.get("user_from").unwrap_or("key_id"))
            .or_pam_err(ErrorCode::ServiceErr)?;
        let part = |name| args.get(name).unwrap_or_default().to_owned();
        let rule = Rule {
            source,
            prefix: part("prefix"),
            suffix: part("suffix"),
        };
        Ok(Self { ca, rule })
    }

    /// Succeeds if it set the login UID, and returns `Ignore` if the user did
    /// not log in with a certificate from one of our CAs. Anything else refuses
    /// the login, as does a certificate for root from another CA.
    fn open_session(&self, pam: &mut Pam, _flags: Flags) -> Result<()> {
        self.attribute(pam).inspect_err(|error| {
            if error.code() != ErrorCode::Ignore {
                // The reason is in the system log, and is not for the user.
                let _ = pam.error("Login refused: cannot tell who this session belongs to.");
            }
        })
    }
}

impl SshcaLoginuid {
    fn attribute(&self, pam: &mut Pam) -> Result<()> {
        let refuse = ErrorCode::SessionErr;

        // sshd always sets this, even if only to an empty string.
        let info = pam.env(AUTH_INFO).ok_or_else(|| {
            refuse.because(format!("{AUTH_INFO} is not set; this module is for sshd"))
        })?;
        let finding = identity::find(info.as_bytes(), &self.rule, || {
            std::fs::read_to_string(&self.ca)
                .map_err(|error| format!("cannot read {}: {error}", self.ca.display()))
        })
        .or_pam_err(refuse)?;

        let identity = match finding {
            Finding::Identity(identity) => identity,
            Finding::NoCertificate => return Err(ErrorCode::Ignore.into()),
            Finding::OtherCa => {
                // For an ordinary account this is harmless: the login UID will
                // be its own. But root would be nobody in particular.
                let user = pam.user()?;
                if account::find(&user).or_pam_err(refuse)?.uid == 0 {
                    return Err(refuse.because(format!(
                        "the certificate for {user:?} is not from a CA in {}",
                        self.ca.display()
                    )));
                }
                pam.log(
                    Level::Warning,
                    format_args!(
                        "the certificate for {user:?} is not from a CA in {}; \
                         not setting the login UID from it",
                        self.ca.display()
                    ),
                );
                return Err(ErrorCode::Ignore.into());
            }
        };

        let account = account::find_person(&identity.username).or_pam_err(refuse)?;
        loginuid::set(account.uid).or_pam_err(refuse)?;

        let target = pam.user()?;
        pam.log(
            Level::Notice,
            format_args!(
                "session for {target:?} attributed to {:?} (uid {}), \
                 certificate ID {:?} serial {}",
                account.name, account.uid, identity.key_id, identity.serial,
            ),
        );
        Ok(())
    }
}

pam_stack::export_module!(SshcaLoginuid);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments() {
        let new = |args: &[&str]| SshcaLoginuid::new(&args.iter().copied().collect());
        let ca = "ca=/etc/ssh/ca.pub";
        assert!(new(&[ca]).is_ok());
        assert!(new(&[ca, "debug", "prefix=", "user_from=key_id"]).is_ok());
        for bad in [
            "prefix",
            "suffix",
            "user_from",
            "user_from=x",
            "prefixes=x",
            ca,
        ] {
            assert!(new(&[ca, bad]).is_err(), "{bad}");
        }
        assert!(new(&[]).is_err());
        for bad in ["ca", "ca=", "ca=ca.pub", "cas=/etc/ssh/ca.pub"] {
            assert!(new(&[bad]).is_err(), "{bad}");
        }
    }
}
