use std::env::{self, current_exe};
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use capctl::{Cap, CapSet};
use log::{debug, error, info, warn};
use nix::sys::stat::{Mode, fchmod};
use nix::unistd::{Gid, Uid};

use crate::installer::Profile;
use crate::util::{
    BOLD, PRIV_BINS, RED, RST, change_dir_to_project_root, detect_priv_bin, is_run0_command,
    is_su_command, is_systemd_run_command, run_checked, run_status,
};
use anyhow::{Context, anyhow};

use super::{CHSR_DEST, MAN_DIR, RAR_BIN_PATH, SR_DEST};
use crate::util::cap_clear;

fn shell_quote(arg: &str) -> String {
    if arg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "@%_+=:,./-".contains(c))
    {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

/// Install `source` at `dest` as a new file of root: a copy, never the build artifact itself.
/// The artifact belongs to the user who built it, and cargo keeps it linked in `target/`: once
/// renamed to `dest`, the installed binary was the same file as one of the build tree, so a
/// `chown -R` of the tree gave it to the user and removed its capabilities, and the user owned
/// it until the installer changed its owner. The copy is made beside `dest` then renamed over
/// it, so that a running binary is never overwritten.
fn install_file(source: &Path, dest: &Path) -> Result<(), anyhow::Error> {
    let name = dest
        .file_name()
        .and_then(|name| name.to_str())
        .context("the destination has no file name")?;
    let tmp = dest.with_file_name(format!(".{name}.{}.new", std::process::id()));
    // a file of a failed installation, in a directory that only root can write
    let _ = fs::remove_file(&tmp);
    let mut input = File::open(source)?;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .open(&tmp)?;
    let copied = io::copy(&mut input, &mut output).and_then(|_| output.sync_all());
    drop(output);
    if let Err(e) = copied.and_then(|()| fs::rename(&tmp, dest)) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn copy_executables(profile: Profile) -> Result<(), anyhow::Error> {
    let chsr_dest = Path::new(RAR_BIN_PATH).join(CHSR_DEST);
    let sr_dest = Path::new(RAR_BIN_PATH).join(SR_DEST);
    let binding = std::env::current_dir()?;
    let cwd = binding
        .to_str()
        .context("unable to get current dir as string")?;
    info!("Current working directory: {cwd}");
    info!(
        "Copying files {}/target/{}/dosr to {} and {}",
        cwd,
        profile,
        sr_dest
            .to_str()
            .expect("Failed to convert sr_dest to string"),
        chsr_dest
            .to_str()
            .expect("Failed to convert chsr_dest to string")
    );
    let s_sr = format!("{cwd}/target/{profile}/dosr");
    let sr = Path::new(&s_sr);
    let s_chsr = format!("{cwd}/target/{profile}/chsr");
    let chsr = Path::new(&s_chsr);
    if !sr.exists() || !chsr.exists() {
        return Err(anyhow!("sr or chsr does not exist in the target directory.
        \nYou may need first to do `sudo cargo clean`.\n{BOLD}{RED}Please build the project first using `cargo xtask build`{RST}"));
    }
    install_file(sr, &sr_dest).context("Failed to install dosr")?;
    install_file(chsr, &chsr_dest).context("Failed to install chsr")?;
    Ok(())
}

/// Where install puts the manual page `file`, a path relative to `target/man/`: a page in a
/// language directory goes into the manual of that language.
pub fn man_page_dest(file: &Path) -> Option<PathBuf> {
    let name = file.file_name()?;
    let mut dest = PathBuf::from(MAN_DIR);
    if let Some(lang) = file.parent().and_then(Path::file_name) {
        dest.push(lang);
    }
    dest.push("man8");
    dest.push(name);
    Some(dest)
}

fn copy_docs() -> Result<(), anyhow::Error> {
    let built = Path::new("target/man");
    // the manual pages are not built without pandoc
    if !built.is_dir() {
        info!("No manual page was built, none is installed");
        return Ok(());
    }
    for file in glob::glob("target/man/**/*").context("Failed to read glob pattern")? {
        let file = file?;
        if file.is_dir() {
            continue;
        }
        let dest = man_page_dest(file.strip_prefix(built)?)
            .with_context(|| format!("{} has no file name", file.display()))?;
        debug!("Copying file: {} to {}", file.display(), dest.display());
        fs::copy(&file, &dest)
            .with_context(|| format!("Unable to copy {} to {}", file.display(), dest.display()))?;
        // the copy has the mode of the built page, which the umask of the user made: 0664 with
        // a umask of 002, a page that the group root could write
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o644))
            .with_context(|| format!("Unable to set the mode of {}", dest.display()))?;
    }
    Ok(())
}

fn chmod() -> Result<(), anyhow::Error> {
    let chsr_dest = Path::new(RAR_BIN_PATH).join(CHSR_DEST);
    let sr_dest = Path::new(RAR_BIN_PATH).join(SR_DEST);
    let sr_file = File::open(sr_dest)?;
    let chsr_file = File::open(chsr_dest)?;
    let mode = Mode::from_bits(0o555).expect("Invalid mode bits");
    fchmod(&sr_file, mode)?;
    fchmod(&chsr_file, mode)?;
    sr_file.sync_all()?;
    chsr_file.sync_all()?;
    Ok(())
}

fn chown() -> Result<(), anyhow::Error> {
    let chsr_dest = Path::new(RAR_BIN_PATH).join(CHSR_DEST);
    let sr_dest = Path::new(RAR_BIN_PATH).join(SR_DEST);
    let uid_owner = Uid::from_raw(0);
    let gid_owner = Gid::from_raw(0);
    nix::unistd::chown(&sr_dest, Some(uid_owner), Some(gid_owner))?;
    nix::unistd::chown(&chsr_dest, Some(uid_owner), Some(gid_owner))?;
    Ok(())
}

fn setfcap() -> Result<(), anyhow::Error> {
    let sr_dest = Path::new(RAR_BIN_PATH).join(SR_DEST);
    let mut file_caps = capctl::caps::FileCaps::empty();
    file_caps.permitted = !CapSet::empty();
    file_caps.set_for_file(sr_dest)?;
    Ok(())
}

#[derive(Debug)]
pub enum Elevated {
    Yes,
    No,
}

impl Elevated {
    #[must_use]
    pub const fn is_yes(&self) -> bool {
        matches!(self, Self::Yes)
    }

    #[must_use]
    pub const fn is_no(&self) -> bool {
        matches!(self, Self::No)
    }
}

fn cap_effective(state: &mut capctl::CapState, cap: Cap) -> Result<(), anyhow::Error> {
    state.effective.clear();
    state.effective.add(cap);
    state.set_current()?;
    Ok(())
}

/// The command that runs `exe install --nested-install` through `priv_exe`, which keeps the
/// name it was found by. su takes a shell command. run0 and systemd-run start a system service:
/// with `--pipe` they stay attached to the terminal, wait for it and return its exit code (without
/// it, systemd-run returns as soon as the service starts, a failure included); the service runs a
/// shell of the system, which runs the installer. systemd-run is given the working directory too,
/// which run0 keeps for root.
#[must_use]
pub fn escalation_command(priv_exe: &Path, exe: &str, profile: Profile) -> Command {
    let mut args = vec![
        shell_quote(exe),
        "install".into(),
        "--nested-install".into(),
    ];
    if profile.is_debug() {
        args.push("--debug".into());
    }
    let mut command = Command::new(priv_exe);
    if is_su_command(priv_exe) {
        command.arg("-c").arg(args.join(" "));
    } else if is_run0_command(priv_exe) {
        command.args(["--pipe", "sh", "-c"]).arg(args.join(" "));
    } else if is_systemd_run_command(priv_exe) {
        command
            .args([
                "--quiet",
                "--collect",
                "--wait",
                "--pipe",
                "--same-dir",
                "sh",
                "-c",
            ])
            .arg(args.join(" "));
    } else {
        command.arg(exe).arg("install").arg("--nested-install");
        if profile.is_debug() {
            command.arg("--debug");
        }
    }
    command
}

/// Why the installer that run0 or systemd-run started may have failed, from the exit code that
/// they return: the system service could not enter the working directory (200, CHDIR) or run it
/// (203, EXEC), or its shell could not run it (126, 127). A service started by the service manager does not run in the session of the
/// caller, as sudo, su and dosr do: `SELinux`, a mount option or the protection of home
/// directories may keep it from running a program built in a home directory. Nothing is copied
/// to work around it: the installer reads the build tree from there anyway.
#[must_use]
pub fn escalation_hint(priv_exe: &Path, code: Option<i32>, exe: &str) -> Option<String> {
    let service = is_run0_command(priv_exe) || is_systemd_run_command(priv_exe);
    (service && matches!(code, Some(126 | 127 | 200 | 203))).then(|| {
        format!(
            "The system service that {} started could not run {exe}: a service may not be allowed to run, or to see, a program in a home directory (SELinux, mount options, ProtectHome; see `journalctl -u 'run-*'`). Elevate with sudo, su or dosr (-p), or build in a directory that system services can run from",
            priv_exe.display()
        )
    })
}

#[allow(clippy::too_many_lines)]
pub fn install(
    priv_exe: Option<&Path>,
    profile: Profile,
    clean_after: bool,
    copy: bool,
) -> Result<Elevated, anyhow::Error> {
    // test if current process has CAP_DAC_OVERRIDE,CAP_CHOWN capabilities
    let mut state = capctl::CapState::get_current()?;
    if !state.permitted.has(Cap::DAC_OVERRIDE)
        || !state.permitted.has(Cap::CHOWN)
        || !state.permitted.has(Cap::SETFCAP)
    {
        let bounding = capctl::bounding::probe();
        // get parent process
        if !bounding.has(Cap::DAC_OVERRIDE)
            || !bounding.has(Cap::CHOWN)
            || !bounding.has(Cap::SETFCAP)
        {
            return Err(anyhow!(
                "The bounding set misses DAC_OVERRIDE, CHOWN or SETFCAP capabilities"
            ));
        } else if env::var("ROOTASROLE_INSTALLER_NESTED").is_ok_and(|v| v == "1") {
            unsafe { env::remove_var("ROOTASROLE_INSTALLER_NESTED") };
            return Err(anyhow!(
                "Unable to elevate required capabilities, is LSM blocking installation?"
            ));
        }

        let detected = priv_exe.is_none().then(detect_priv_bin).flatten();
        let priv_exe = priv_exe.or(detected.as_deref()).ok_or_else(|| {
            anyhow!(
                "No program to elevate the installer was found ({SR_DEST}, {}): run {} as an administrator, or name one with -p",
                PRIV_BINS.join(", "),
                current_exe().map_or_else(|_| "xtask".into(), |exe| exe.display().to_string())
            )
        })?;
        change_dir_to_project_root()?; // change to the root of the project before elevating privileges
        unsafe { env::set_var("ROOTASROLE_INSTALLER_NESTED", "1") };
        log::warn!("Elevating privileges...");
        let current_exe_path = current_exe()?;
        let current_exe_str = current_exe_path
            .to_str()
            .context("Failed to get current exe path")?
            .to_string();
        let mut command = escalation_command(priv_exe, &current_exe_str, profile);
        let status = run_status(&mut command, "run privileged installer")
            .context("Failed to run privileged binary")?;
        if !status.success() {
            if let Some(hint) = escalation_hint(priv_exe, status.code(), &current_exe_str) {
                error!("{hint}");
            }
            return Err(anyhow!(
                "The privileged installer failed through {} ({status}): run {current_exe_str} as an administrator, or name another program with -p",
                priv_exe.display()
            ));
        }
        return Ok(Elevated::Yes);
    }
    unsafe { env::remove_var("ROOTASROLE_INSTALLER_NESTED") };
    if copy {
        //raise dac_override to copy files
        cap_effective(&mut state, Cap::DAC_OVERRIDE).context("Failed to raise DAC_OVERRIDE")?;

        // cp target/{release}/dosr,chsr,capable /usr/bin
        copy_executables(profile).context("Failed to copy sr and chsr files")?;

        if let Err(e) = copy_docs() {
            warn!("Unable to copy docs : {e}");
        }

        // drop dac_override
        cap_clear(&mut state).context("Failed to drop effective DAC_OVERRIDE")?;
    }

    cap_effective(&mut state, Cap::FOWNER).context("Failed to raise CHOWN")?;

    // set file mode to 555 for sr and chsr
    chmod().context("Failed to set file mode for sr and chsr")?;

    // raise chown and setfcap to set owner
    cap_effective(&mut state, Cap::CHOWN).context("Failed to raise CHOWN")?;

    // chown sr and chsr to root:root
    chown().context("Failed to chown sr and chsr")?;

    // drop chown, raise setfcap capabilities
    cap_effective(&mut state, Cap::SETFCAP).context("Failed to raise SETFCAP")?;

    // set file capabilities for sr only
    setfcap().context("Failed to set file capabilities on /usr/bin/dosr")?;

    // drop all capabilities
    cap_clear(&mut state).context("Failed to drop effective capabilities")?;

    if clean_after {
        run_checked(
            std::process::Command::new("cargo").args(["clean"]),
            "clean project",
        )
        .context("Failed to clean the project")?;
    }
    Ok(Elevated::No)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(command: &Command) -> Vec<String> {
        command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn test_the_command_of_each_escalation() {
        let exe = "/home/me/Root As Role/target/release/xtask";
        let shell = "'/home/me/Root As Role/target/release/xtask' install --nested-install";
        // run0 was given its target, systemd-run, and took the last branch: detached
        let run0 = escalation_command(Path::new("/usr/bin/run0"), exe, Profile::Release);
        assert_eq!(run0.get_program(), "/usr/bin/run0");
        assert_eq!(args(&run0), ["--pipe", "sh", "-c", shell]);
        let systemd_run =
            escalation_command(Path::new("/usr/bin/systemd-run"), exe, Profile::Release);
        assert_eq!(
            args(&systemd_run),
            [
                "--quiet",
                "--collect",
                "--wait",
                "--pipe",
                "--same-dir",
                "sh",
                "-c",
                shell
            ]
        );
        let su = escalation_command(Path::new("/usr/bin/su"), exe, Profile::Debug);
        assert_eq!(args(&su), ["-c", &format!("{shell} --debug")]);
        let sudo = escalation_command(Path::new("/usr/bin/sudo"), exe, Profile::Debug);
        assert_eq!(args(&sudo), [exe, "install", "--nested-install", "--debug"]);
    }

    #[test]
    fn test_why_a_service_could_not_run_the_installer() {
        let exe = "/home/me/RootAsRole/target/release/xtask";
        for (priv_exe, code, hint) in [
            ("/usr/bin/run0", Some(203), true),
            ("/usr/bin/systemd-run", Some(126), true),
            ("/usr/bin/run0", Some(127), true),
            ("/usr/bin/run0", Some(200), true),
            // the installer itself failed
            ("/usr/bin/run0", Some(1), false),
            ("/usr/bin/run0", None, false),
            // sudo, su and dosr run it in the session of the caller
            ("/usr/bin/sudo", Some(203), false),
        ] {
            let found = escalation_hint(Path::new(priv_exe), code, exe);
            assert_eq!(found.is_some(), hint, "{priv_exe} {code:?}");
            if let Some(found) = found {
                assert!(found.contains(exe) && found.contains("-p"), "{found}");
            }
        }
    }
}
