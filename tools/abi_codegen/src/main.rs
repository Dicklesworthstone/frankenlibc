//! Run the measured shared-library build on RCH's Cargo lane.
//! RCH 2.1.44 recognizes cargo run but rejects cargo rustc. Job mode would
//! lose the clean Git checkout and worker source receipt. Keep the final
//! compiler under Cargo, including its dependency graph and rustc wrapper.

use std::env;
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

fn shared_library(target: Option<OsString>) -> std::io::Result<Command> {
    let cargo = env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let target = target
        .filter(|value| Path::new(value).is_absolute())
        .ok_or_else(|| std::io::Error::other("missing isolated CARGO_TARGET_DIR"))?;
    // cargo run preserves the workspace cwd. Use its toolchain and the same
    // isolated output directory so RCH retrieves the library it measured.
    let mut command = Command::new(cargo);
    command
        .args(["rustc", "--crate-type", "cdylib", "--target-dir"])
        .arg(target);
    Ok(command)
}

fn main() -> std::io::Result<()> {
    Err(shared_library(env::var_os("CARGO_TARGET_DIR"))?
        .args(env::args_os().skip(1))
        .exec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_only_the_shared_library_in_the_assigned_directory() {
        let command = shared_library(Some("/worker/job 1".into())).unwrap();
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [
                "rustc",
                "--crate-type",
                "cdylib",
                "--target-dir",
                "/worker/job 1"
            ]
        );
    }

    #[test]
    fn no_implicit_workspace_target() {
        for target in [None, Some("".into()), Some("target".into())] {
            assert!(shared_library(target).is_err());
        }
    }
}
