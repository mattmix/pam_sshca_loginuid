//! Sets the login UID, which the kernel records with every audit event.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, Write};

/// The kernel lets a process set only its own. Children inherit it.
const PATH: &str = "/proc/self/loginuid";

pub fn set(uid: u32) -> Result<(), String> {
    try_set(uid).map_err(|error| format!("cannot set {PATH} to {uid}: {error}"))
}

fn try_set(uid: u32) -> io::Result<()> {
    let wanted = uid.to_string();
    let mut file = OpenOptions::new().read(true).write(true).open(PATH)?;
    // Setting it again may not be allowed, even to the same value.
    if read(&mut file)? == wanted {
        return Ok(());
    }
    file.rewind()?;
    // The kernel only accepts the number in one piece, from the start.
    if file.write(wanted.as_bytes())? != wanted.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    match read(&mut file)? {
        now if now == wanted => Ok(()),
        now => Err(io::Error::other(format!("it is still {now}"))),
    }
}

fn read(file: &mut File) -> io::Result<String> {
    let mut text = String::new();
    file.rewind()?;
    file.read_to_string(&mut text)?;
    Ok(text.trim_end().to_owned())
}
