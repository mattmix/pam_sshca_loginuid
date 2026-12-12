//! Finds out who a certificate was issued to.
//!
//! sshd has already checked the certificate by the time this runs: that it is
//! valid, that its signature is correct, and that it is from a CA that may sign
//! for this account. None of that is repeated here.
//!
//! That CA need not be the administrator's, though, and sshd does not say. Any
//! user can put a `cert-authority` line in their own `authorized_keys`, log in
//! to their own account with a certificate they signed themselves, and have it
//! say it was issued to somebody else. So the administrator names the CAs that
//! count.

use ssh_key::{Certificate, PublicKey};

type Result<T, E = String> = std::result::Result<T, E>;

/// The part of the certificate that names the user.
#[derive(Debug, PartialEq, Eq)]
pub enum Source {
    KeyId,
    Extension(String),
}

impl Source {
    pub fn parse(text: &str) -> Result<Self> {
        match text.split_once(':') {
            None if text == "key_id" => Ok(Self::KeyId),
            Some(("extension", name)) if !name.is_empty() => Ok(Self::Extension(name.to_owned())),
            _ => Err(format!(
                "bad argument user_from={text}: expected key_id or extension:NAME"
            )),
        }
    }
}

/// How to get a username from a certificate.
#[derive(Debug)]
pub struct Rule {
    pub source: Source,
    /// Text that must come before the username, and is removed.
    pub prefix: String,
    /// Text that must come after the username, and is removed.
    pub suffix: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Identity {
    pub username: String,
    pub key_id: String,
    pub serial: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Finding {
    /// The user logged in with a certificate from one of our CAs.
    Identity(Identity),
    /// The user logged in with a certificate, but not from one of our CAs.
    OtherCa,
    /// The user logged in some other way.
    NoCertificate,
}

/// Looks for a certificate in `SSH_AUTH_INFO_0`.
///
/// That has a line for each authentication method that was completed, such as
/// `publickey ssh-ed25519-cert-v01@openssh.com AAAA...`.
///
/// `read_cas` is only called if there is a certificate, so that a missing file
/// does not get in the way of other ways to log in.
pub fn find(
    auth_info: &[u8],
    rule: &Rule,
    read_cas: impl FnOnce() -> Result<String>,
) -> Result<Finding> {
    let auth_info = std::str::from_utf8(auth_info).map_err(|error| error.to_string())?;
    let certificates = auth_info
        .lines()
        .filter_map(certificate_in)
        .collect::<Result<Vec<_>>>()?;
    if certificates.is_empty() {
        return Ok(Finding::NoCertificate);
    }

    let cas = parse_cas(&read_cas()?)?;
    let is_ours = |certificate: &&Certificate| {
        cas.iter()
            .any(|ca| ca.key_data() == certificate.signature_key())
    };
    let mut found: Option<Identity> = None;
    for certificate in certificates.iter().filter(is_ours) {
        let identity = identify(certificate, rule)?;
        // sshd can be set up to require two keys. They must agree.
        if let Some(other) = &found
            && other.username != identity.username
        {
            return Err(format!(
                "certificates for two users: {:?} and {:?}",
                other.username, identity.username
            ));
        }
        found = Some(identity);
    }
    Ok(found.map_or(Finding::OtherCa, Finding::Identity))
}

/// Reads a file in the format of sshd's `TrustedUserCAKeys`.
fn parse_cas(text: &str) -> Result<Vec<PublicKey>> {
    let cas = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| {
            PublicKey::from_openssh(line).map_err(|error| format!("bad line in CA file: {error}"))
        })
        .collect::<Result<Vec<_>>>()?;
    if cas.is_empty() {
        return Err("there are no keys in the CA file".to_owned());
    }
    Ok(cas)
}

/// The certificate in one line of `SSH_AUTH_INFO_0`, if there is one.
fn certificate_in(line: &str) -> Option<Result<Certificate>> {
    let mut fields = line.split(' ');
    if fields.next()? != "publickey" {
        return None;
    }
    let algorithm = fields.next()?;
    if !algorithm.contains("-cert-") {
        return None;
    }
    let data = fields.next().unwrap_or_default();
    // We cannot tell if a certificate we cannot read names somebody, so this
    // is an error and not the same as having no certificate.
    let certificate = Certificate::from_openssh(&format!("{algorithm} {data}"))
        .map_err(|error| format!("cannot read the {algorithm} certificate: {error}"));
    Some(certificate)
}

/// Reads the username from a certificate.
fn identify(certificate: &Certificate, rule: &Rule) -> Result<Identity> {
    let text = match &rule.source {
        Source::KeyId => certificate.key_id(),
        Source::Extension(name) => certificate
            .extensions()
            .get(name)
            .ok_or_else(|| format!("the certificate has no extension {name:?}"))?,
    };
    let username = text
        .strip_prefix(&rule.prefix)
        .and_then(|text| text.strip_suffix(&rule.suffix))
        .ok_or_else(|| {
            format!(
                "{text:?} does not start with {:?} and end with {:?}",
                rule.prefix, rule.suffix
            )
        })?;
    if !is_plausible_username(username) {
        return Err(format!("{username:?} is not a username"));
    }
    Ok(Identity {
        username: username.to_owned(),
        key_id: certificate.key_id().to_owned(),
        serial: certificate.serial(),
    })
}

/// Rejects what could not be a name in `/etc/passwd`, but does allow names
/// from a directory, such as `alice@example.com` and `EXAMPLE\alice`.
fn is_plausible_username(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, ':' | '/' | ','))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Made by scripts/make-test-data.sh.
    const CA: &str = include_str!("../tests/data/ca.pub");
    const RSA_CA: &str = include_str!("../tests/data/rsa_ca.pub");
    const ECDSA_CA: &str = include_str!("../tests/data/ecdsa_ca.pub");
    const ALICE: &str = include_str!("../tests/data/alice-cert.pub");
    const BOB: &str = include_str!("../tests/data/bob-cert.pub");
    const ALICE_RSA: &str = include_str!("../tests/data/alice_rsa-cert.pub");
    const ALICE_ECDSA: &str = include_str!("../tests/data/alice_ecdsa-cert.pub");
    /// Says `alice` too, but is from a CA that is not ours.
    const FORGED: &str = include_str!("../tests/data/forged-cert.pub");
    const PLAIN: &str = include_str!("../tests/data/user.pub");

    const EXTENSION: &str = "loginuid@example.com";

    fn rule(source: &str, prefix: &str, suffix: &str) -> Rule {
        Rule {
            source: Source::parse(source).unwrap(),
            prefix: prefix.to_owned(),
            suffix: suffix.to_owned(),
        }
    }

    /// A line of `SSH_AUTH_INFO_0` as sshd writes it, without the comment.
    fn line(key: &str) -> String {
        let fields: Vec<_> = key.split_whitespace().take(2).collect();
        format!("publickey {}\n", fields.join(" "))
    }

    /// With all of our CAs.
    fn find_in(info: &str, rule: &Rule) -> Result<Finding> {
        find(info.as_bytes(), rule, || {
            Ok(format!("# ours\n\n{CA}{RSA_CA}{ECDSA_CA}"))
        })
    }

    fn username(info: &str, rule: &Rule) -> String {
        match find_in(info, rule) {
            Ok(Finding::Identity(identity)) => identity.username,
            other => panic!("no identity: {other:?}"),
        }
    }

    fn is_refused(info: &str, rule: &Rule) -> bool {
        find_in(info, rule).is_err()
    }

    #[test]
    fn from_the_key_id() {
        let rule = rule("key_id", "oidc-", "@example.com");
        assert_eq!(
            find_in(&line(ALICE), &rule),
            Ok(Finding::Identity(Identity {
                username: "alice".to_owned(),
                key_id: "oidc-alice@example.com".to_owned(),
                serial: 7,
            }))
        );
        assert_eq!(username(&line(ALICE_RSA), &rule), "alice");
        assert_eq!(username(&line(ALICE_ECDSA), &rule), "alice");
    }

    #[test]
    fn from_an_extension() {
        let rule = rule(&format!("extension:{EXTENSION}"), "", "");
        assert_eq!(username(&line(ALICE), &rule), "alice");
        let missing = Rule {
            source: Source::Extension("other@example.com".to_owned()),
            ..rule
        };
        assert!(is_refused(&line(ALICE), &missing));
    }

    #[test]
    fn other_ways_to_log_in_need_no_ca_file() {
        let mut hostbased = line(ALICE);
        hostbased.replace_range(.."publickey".len(), "hostbased");
        for info in ["", "password\n", &line(PLAIN), &hostbased] {
            let rule = rule("key_id", "", "");
            let finding = find(info.as_bytes(), &rule, || Err("no file".to_owned()));
            assert_eq!(finding, Ok(Finding::NoCertificate), "for {info:?}");
        }
    }

    #[test]
    fn a_certificate_from_another_ca_names_nobody() {
        let rule = rule("key_id", "oidc-", "@example.com");
        assert_eq!(find_in(&line(FORGED), &rule), Ok(Finding::OtherCa));
    }

    #[test]
    fn a_bad_ca_file_is_refused() {
        let rule = rule("key_id", "", "");
        let with = |cas: Result<String>| find(line(ALICE).as_bytes(), &rule, || cas);
        for bad in ["", "# nothing\n", &format!("{CA}nonsense\n")] {
            assert!(with(Ok(bad.to_owned())).is_err(), "{bad:?}");
        }
        assert!(with(Err("no file".to_owned())).is_err());
    }

    #[test]
    fn unreadable_certificates_are_refused() {
        for algorithm in [
            "ssh-ed25519-cert-v01@openssh.com",
            "ssh-new-cert-v02@openssh.com",
        ] {
            let info = format!("publickey {algorithm} AAAA\n");
            assert!(is_refused(&info, &rule("key_id", "", "")));
        }
    }

    #[test]
    fn the_prefix_and_suffix_are_required() {
        for (prefix, suffix) in [
            ("token-", "@example.com"),
            ("oidc-", "@example.org"),
            // Nothing is left, or they overlap.
            ("oidc-alice", "@example.com"),
            ("oidc-alice@", "@example.com"),
        ] {
            assert!(is_refused(&line(ALICE), &rule("key_id", prefix, suffix)));
        }
    }

    #[test]
    fn two_certificates_must_agree() {
        let rule = rule("key_id", "oidc-", "@example.com");
        let same = format!("{}{}", line(ALICE), line(ALICE_RSA));
        assert_eq!(username(&same, &rule), "alice");
        let different = format!("{}{}", line(ALICE), line(BOB));
        assert!(is_refused(&different, &rule));
        // One that is not ours neither counts nor gets in the way: the other
        // is enough to know who it is.
        let forged = format!("{}{}", line(FORGED), line(BOB));
        assert_eq!(username(&forged, &rule), "bob");
    }

    #[test]
    fn usernames() {
        for name in ["alice", "a.b-c_d$", "alice@example.com", "EXAMPLE\\alice"] {
            assert!(is_plausible_username(name), "{name}");
        }
        for name in ["", "-x", "a b", "a:b", "a/b", "a,b", "a\nb", "a\0b"] {
            assert!(!is_plausible_username(name), "{name:?}");
        }
    }

    #[test]
    fn sources() {
        assert_eq!(Source::parse("key_id"), Ok(Source::KeyId));
        let extension = Source::Extension("a:b@c".to_owned());
        assert_eq!(Source::parse("extension:a:b@c"), Ok(extension));
        for text in ["", "keyid", "extension", "extension:", "principal:x"] {
            assert!(Source::parse(text).is_err(), "{text}");
        }
    }
}
