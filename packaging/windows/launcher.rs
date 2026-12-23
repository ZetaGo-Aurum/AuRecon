// SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
//! aurecon.exe: starts the Python next to it. A .cmd file would ask
//! "Terminate batch job (Y/N)?" at every Ctrl+C, and other shells would not
//! find it.

use std::{env, process};

extern "system" {
    fn SetConsoleCtrlHandler(handler: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
}

/// Ctrl+C reaches Python as well; Python decides what to do with it.
unsafe extern "system" fn wait_for_python(_: u32) -> i32 {
    1
}

fn main() {
    // A link in a folder on the PATH must lead to the real place.
    let here = env::current_exe().and_then(|p| p.canonicalize()).unwrap_or_else(|e| fail(&format!("where am I? {e}")));
    let python = here.with_file_name("python").join("python.exe");
    unsafe { SetConsoleCtrlHandler(Some(wait_for_python), 1) };
    let status = process::Command::new(&python).args(["-I", "-X", "utf8", "-m", "aurecon"]).args(env::args_os().skip(1)).status();
    match status {
        Ok(status) => process::exit(status.code().unwrap_or(1)),
        Err(e) => fail(&format!("{}: {e}", python.display())),
    }
}

fn fail(why: &str) -> ! {
    eprintln!("aurecon: {why}");
    process::exit(1)
}
