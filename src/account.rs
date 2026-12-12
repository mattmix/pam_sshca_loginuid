//! Finds user accounts.

use std::ffi::{CStr, CString};
use std::io;
use std::mem::MaybeUninit;
use std::ptr;

#[derive(Debug)]
pub struct Account {
    /// As the system spells it, which may differ from what was asked for if
    /// the user directory ignores case.
    pub name: String,
    pub uid: u32,
}

pub fn find(name: &str) -> Result<Account, String> {
    lookup(name)
        .map_err(|error| format!("cannot look up user {name:?}: {error}"))?
        .ok_or_else(|| format!("there is no user {name:?}"))
}

/// Finds an account that a session can be attributed to.
pub fn find_person(name: &str) -> Result<Account, String> {
    let account = find(name)?;
    match account.uid {
        // The point is to tell administrators apart.
        0 => Err(format!(
            "user {name:?} has UID 0, which says nothing about who it is"
        )),
        // The kernel takes this to mean that there is no login UID.
        u32::MAX => Err(format!("user {name:?} has an invalid UID")),
        _ => Ok(account),
    }
}

fn lookup(name: &str) -> io::Result<Option<Account>> {
    let name = CString::new(name)?;
    let mut entry = MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0; 1024];
    loop {
        let mut found = ptr::null_mut();
        // SAFETY: the pointers are valid and the length is right.
        let status = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                entry.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found,
            )
        };
        match status {
            libc::EINTR => {}
            libc::ERANGE if buffer.len() < 1 << 20 => buffer.resize(buffer.len() * 2, 0),
            0 if found.is_null() => return Ok(None),
            0 => {
                // SAFETY: on success this points to `entry`, whose strings are
                // in `buffer`. Both are still there.
                let (name, uid) = unsafe { (CStr::from_ptr((*found).pw_name), (*found).pw_uid) };
                let name = name.to_string_lossy().into_owned();
                return Ok(Some(Account { name, uid }));
            }
            _ => return Err(io::Error::from_raw_os_error(status)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts() {
        assert_eq!(find_person("daemon").unwrap().name, "daemon");
        assert_eq!(find("root").unwrap().uid, 0);
        assert!(find_person("root").unwrap_err().contains("UID 0"));
        assert!(
            find("no-such-user")
                .unwrap_err()
                .contains("there is no user")
        );
    }
}
