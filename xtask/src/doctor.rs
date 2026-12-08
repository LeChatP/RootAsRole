//! `cargo xtask doctor`: what the system needs to build and run `RootAsRole`, and what is installed.
//! It only reads: run as root, it also checks the policy files, which only root can read. Its
//! output is meant to be joined to a bug report.

use std::{
    fs::{self, File},
    io::{self, BufRead, BufReader},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Command,
};

use capctl::caps::FileCaps;
use clap::Parser;
use log::{error, info, warn};
use serde_json::Value;

use crate::{
    configure::{
        PAM_CONFIGS, PREVIOUS_PAM_CONFIGS, PolicyFiles, pam_config, policy_files,
        policy_without_root_file,
    },
    installer::{CHSR_DEST, RAR_BIN_PATH, SR_DEST, dependencies},
    util::{
        OsTarget, PACKAGE_VERSION, PAM_CONFIG_SERVICE, RAR_CFG_DATA_PATH, RAR_CFG_PATH,
        RAR_CFG_TYPE, command_exists, detect_priv_bin, get_os, is_immutable, missing_file_caps,
    },
};

/// The command that shows the log of dosr, empty on a system without one.
const RAR_LOG_COMMAND: &str = env!("RAR_LOG_COMMAND");

/// Where Linux-PAM looks for a service: the administrator's directory first, then the one of the
/// distribution, where packages may put theirs.
const PAM_DIRS: &[&str] = &["/etc/pam.d", "/usr/lib/pam.d"];

#[derive(Debug, Parser)]
pub struct DoctorOptions {
    /// Also check optional packaging/build tools
    #[clap(long)]
    pub full: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Fine,
    /// Worth knowing, dosr works anyway
    Note,
    /// dosr fails, or is not safe, until it is fixed
    Problem,
}

/// What doctor found about the installation, logged as it is found.
#[derive(Debug, Default)]
struct Findings(Vec<(Level, String)>);

impl Findings {
    fn push(&mut self, level: Level, message: String) {
        match level {
            Level::Fine => info!("{message}"),
            Level::Note => warn!("{message}"),
            Level::Problem => error!("{message}"),
        }
        self.0.push((level, message));
    }
    fn fine(&mut self, message: impl Into<String>) {
        self.push(Level::Fine, message.into());
    }
    fn note(&mut self, message: impl Into<String>) {
        self.push(Level::Note, message.into());
    }
    fn problem(&mut self, message: impl Into<String>) {
        self.push(Level::Problem, message.into());
    }
    fn problems(&self) -> usize {
        self.0
            .iter()
            .filter(|(level, _)| *level == Level::Problem)
            .count()
    }
    #[cfg(test)]
    fn has(&self, level: Level, needle: &str) -> bool {
        self.0
            .iter()
            .any(|(l, message)| *l == level && message.contains(needle))
    }
}

pub fn doctor(opts: &DoctorOptions) -> Result<(), anyhow::Error> {
    // the installation is checked on a system that xtask does not know too
    let os = match get_os(None) {
        Ok(os) => {
            info!("Detected target OS: {os}");
            Some(os)
        }
        Err(e) => {
            warn!("{e:#}: the packages are not checked");
            None
        }
    };

    if let Some(priv_bin) = detect_priv_bin() {
        info!("Privilege escalator: {}", priv_bin.display());
    } else {
        warn!("No privilege escalator detected (dosr/sudo/doas)");
    }

    for command in ["cargo", "git"] {
        if command_exists(command) {
            info!("Found required command: {command}");
        } else {
            warn!("Missing required command: {command}");
        }
    }

    if let Some(os) = &os {
        check_packages(os)?;
    }

    if opts.full {
        for command in ["gzip", "upx"] {
            if command_exists(command) {
                info!("Found optional command: {command}");
            } else {
                warn!("Missing optional command: {command}");
            }
        }
    }

    let mut findings = Findings::default();
    check_installation(&mut findings, os.as_ref());

    if RAR_LOG_COMMAND.is_empty() {
        info!(
            "dosr writes why it refuses a command in the system log, not on the terminal: join its lines to a bug report"
        );
    } else {
        info!(
            "dosr writes why it refuses a command in the system log, not on the terminal: read it with `{RAR_LOG_COMMAND}` (as root if your user cannot read the system log), and join its lines to a bug report"
        );
    }
    match findings.problems() {
        0 => {
            info!("No problem found in the installation");
            Ok(())
        }
        n => Err(anyhow::anyhow!("{n} problem(s) found in the installation")),
    }
}

fn check_packages(os: &OsTarget) -> Result<(), anyhow::Error> {
    for (build, what) in [(false, "run"), (true, "build")] {
        match dependencies::missing_packages(os, build) {
            Ok(missing) if missing.is_empty() => info!("Found the packages to {what} RootAsRole"),
            Ok(missing) => warn!("{}", dependencies::missing_message(os, build, &missing)?),
            Err(e) => warn!("The packages to {what} RootAsRole cannot be checked: {e:#}"),
        }
    }
    match dependencies::missing_optional(os) {
        Ok(missing) => {
            for (package, purpose) in missing {
                warn!(
                    "{}",
                    dependencies::optional_message(os, &package, &purpose)?
                );
            }
        }
        Err(e) => warn!("The optional packages cannot be checked: {e:#}"),
    }
    Ok(())
}

fn check_installation(findings: &mut Findings, os: Option<&OsTarget>) {
    let dosr = Path::new(RAR_BIN_PATH).join(SR_DEST);
    let chsr = Path::new(RAR_BIN_PATH).join(CHSR_DEST);
    let owner = |path: &Path| {
        os.map(|os| dependencies::package_owner(os, path))
            .transpose()
            .ok()
            .flatten()
            .flatten()
    };
    let dosr_there = check_binary(findings, &dosr, true, owner(&dosr));
    let chsr_there = check_binary(findings, &chsr, false, owner(&chsr));
    match (dosr_there, chsr_there) {
        (true, false) | (false, true) => findings.problem(format!(
            "Only one of {} and {} is installed: a former installation or uninstall stopped halfway",
            dosr.display(),
            chsr.display()
        )),
        (false, false) => findings.note(format!(
            "RootAsRole is not installed in {RAR_BIN_PATH}"
        )),
        (true, true) => {
            check_version(findings, &dosr);
            check_session(findings);
        }
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    check_first_in_path(
        findings,
        &std::env::split_paths(&path).collect::<Vec<_>>(),
        &dosr,
    );
    check_former_sr(findings, &Path::new(RAR_BIN_PATH).join("sr"));
    let services: Vec<PathBuf> = PAM_DIRS
        .iter()
        .map(|dir| Path::new(dir).join(PAM_CONFIG_SERVICE))
        .collect();
    check_pam_service(findings, &services, os, dosr_there);
    check_policy(
        findings,
        Path::new(RAR_CFG_PATH),
        Path::new(RAR_CFG_DATA_PATH),
        dosr_there,
    );
}

/// The mount options of the file system of `path`, from `/proc/mounts`.
fn mount_options(path: &Path) -> io::Result<Option<String>> {
    let mut longest = 0;
    let mut options = None;
    for line in BufReader::new(File::open("/proc/mounts")?).lines() {
        let line = line?;
        let fields: Vec<&str> = line.split_whitespace().collect();
        if let [_, mount_point, _, mount_options, ..] = fields[..]
            && path.starts_with(mount_point)
            && mount_point.len() >= longest
        {
            longest = mount_point.len();
            options = Some(mount_options.to_string());
        }
    }
    Ok(options)
}

/// Check the binary at `path`, owned by the package `package`; `privileged`: it needs file
/// capabilities. Whether it is there.
fn check_binary(
    findings: &mut Findings,
    path: &Path,
    privileged: bool,
    package: Option<String>,
) -> bool {
    let shown = path.display();
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return false,
        Err(e) => {
            findings.problem(format!("{shown}: {e}"));
            return true;
        }
    };
    if meta.file_type().is_symlink() {
        findings.note(format!(
            "{shown} is a symbolic link to {}: install puts a file",
            fs::read_link(path).map_or_else(|e| e.to_string(), |t| t.display().to_string())
        ));
    }
    let meta = match fs::metadata(path) {
        Ok(meta) => meta,
        Err(e) => {
            findings.problem(format!("{shown}: {e}"));
            return true;
        }
    };
    match package {
        Some(package) => findings.fine(format!("{shown} belongs to the package {package}")),
        None => findings.fine(format!(
            "{shown} belongs to no package: cargo xtask install, or a copy"
        )),
    }
    if meta.uid() != 0 {
        findings.problem(format!(
            "{shown} belongs to the user {}, not root: that user can replace it",
            meta.uid()
        ));
    }
    if meta.mode() & 0o022 != 0 {
        findings.problem(format!(
            "{shown} can be written by its group or by other users (mode {:o})",
            meta.mode() & 0o7777
        ));
    }
    let caps = FileCaps::get_for_file(path);
    if privileged {
        match caps {
            Ok(Some(caps)) => {
                let missing = missing_file_caps(caps.permitted);
                if missing.is_empty() {
                    findings.fine(format!("{shown} has its file capabilities"));
                } else {
                    findings.problem(format!(
                        "{shown} lacks the file capabilities {}: dosr fails with \"Insufficient privileges\"; cargo xtask install sets them",
                        missing.join(", ")
                    ));
                }
            }
            Ok(None) => findings.problem(format!(
                "{shown} has no file capabilities: dosr fails with \"Insufficient privileges\"; cargo xtask install sets them (a copy without its extended attributes loses them)"
            )),
            Err(e) => findings.problem(format!("{shown}: its capabilities cannot be read: {e}")),
        }
        match mount_options(path) {
            Ok(Some(options)) if options.split(',').any(|option| option == "nosuid") => {
                findings.problem(format!(
                    "{shown} is on a file system mounted nosuid: the kernel ignores its file capabilities"
                ));
            }
            Ok(_) => {}
            Err(e) => findings.note(format!("/proc/mounts cannot be read: {e}")),
        }
    } else if let Ok(Some(_)) = caps {
        findings.note(format!(
            "{shown} has file capabilities, which install does not give it"
        ));
    }
    true
}

/// The version that the installed dosr prints: `-v` stops before the policy and PAM.
fn check_version(findings: &mut Findings, dosr: &Path) {
    match Command::new(dosr).arg("-v").output() {
        Ok(output) if output.status.success() => {
            let printed = String::from_utf8_lossy(&output.stdout);
            let version = printed
                .trim()
                .rsplit(' ')
                .next()
                .unwrap_or_default()
                .to_string();
            if version == PACKAGE_VERSION.to_string() {
                findings.fine(format!("{} is version {version}", dosr.display()));
            } else {
                findings.note(format!(
                    "{} is version {version}, this source tree is {PACKAGE_VERSION}",
                    dosr.display()
                ));
            }
        }
        Ok(output) => findings.problem(format!(
            "{} -v failed ({}): {}",
            dosr.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(e) => findings.problem(format!("{} cannot be run: {e}", dosr.display())),
    }
}

/// What keeps dosr from getting its capabilities in this session, whatever its file has.
fn check_session(findings: &mut Findings) {
    if capctl::prctl::get_no_new_privs().unwrap_or(false) {
        findings.note(
            "no_new_privs is set in this session: dosr cannot get its capabilities from here (a sandbox, a container, a service with NoNewPrivileges=yes)",
        );
    }
    let missing = missing_file_caps(capctl::bounding::probe());
    if !missing.is_empty() {
        findings.note(format!(
            "the bounding set of this session lacks {}: dosr cannot get them from here",
            missing.join(", ")
        ));
    }
}

/// Which `dosr` the shell runs: the first one of `path_dirs`, which may not be the installed one.
fn check_first_in_path(findings: &mut Findings, path_dirs: &[PathBuf], installed: &Path) {
    let Some(first) = path_dirs
        .iter()
        .map(|dir| dir.join(SR_DEST))
        .find(|candidate| candidate.is_file())
    else {
        if installed.exists() {
            findings.note(format!(
                "dosr is not in the PATH of this session, run it as {}",
                installed.display()
            ));
        }
        return;
    };
    let same = |a: &Path, b: &Path| match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };
    if installed.exists() && !same(&first, installed) {
        findings.problem(format!(
            "`dosr` runs {}, found before {} in PATH: a copy of `cargo install` or of another installation, without the file capabilities of the installed one",
            first.display(),
            installed.display()
        ));
    } else if !installed.exists() {
        findings.note(format!(
            "`dosr` runs {}, not installed in {RAR_BIN_PATH}",
            first.display()
        ));
    }
}

/// `RootAsRole` 3.1.1 and before installed dosr as `sr`, with file capabilities, and its uninstall
/// never removed it: it keeps its privileges. Another program named `sr` has no capabilities.
fn check_former_sr(findings: &mut Findings, sr: &Path) {
    if let Ok(Some(_)) = FileCaps::get_for_file(sr) {
        findings.problem(format!(
            "{} has file capabilities: likely the dosr of RootAsRole 3.1.1 or before, never removed; it keeps its privileges, remove it (and /etc/pam.d/sr)",
            sr.display()
        ));
    }
}

/// The PAM service of dosr: the first of `services` that exists is the one that PAM reads.
fn check_pam_service(
    findings: &mut Findings,
    services: &[PathBuf],
    os: Option<&OsTarget>,
    installed: bool,
) {
    let Some((service, content)) =
        services
            .iter()
            .find_map(|service| match fs::read_to_string(service) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                content => Some((service, content)),
            })
    else {
        let message = format!(
            "There is no PAM service {PAM_CONFIG_SERVICE} in {}: PAM applies the service `other`, which refuses everything on most systems, so dosr fails with \"Authentication failed\"; cargo xtask configure deploys it",
            PAM_DIRS.join(" or ")
        );
        if installed {
            findings.problem(message);
        } else {
            findings.note(message);
        }
        return;
    };
    let shown = service.display();
    let content = match content {
        Ok(content) => content,
        Err(e) => {
            findings.note(format!("{shown} cannot be read: {e}"));
            return;
        }
    };
    if content.trim().is_empty() {
        findings.problem(format!(
            "{shown} is empty, as a failed installation left it: PAM refuses dosr; cargo xtask configure deploys it again"
        ));
    } else if PREVIOUS_PAM_CONFIGS.contains(&content.as_str()) {
        findings.problem(format!(
            "{shown} is the service of an older installer, which opens a login session at each run; cargo xtask configure replaces it"
        ));
    } else if PAM_CONFIGS.contains(&content.as_str()) {
        match os {
            Some(os) if pam_config(os) != content => findings.problem(format!(
                "{shown} is the service that install deploys on another distribution than {os}: it includes stacks that {os} may not have; remove it, then cargo xtask configure deploys the one of {os}"
            )),
            _ => findings.fine(format!("{shown} is the service that install deploys")),
        }
    } else {
        findings.note(format!(
            "{shown} is not the service that install deploys: changed by the administrator, or from a package"
        ));
    }
}

/// Check the permissions of a policy file as dosr does (`check_others_permissions` of
/// rootasrole-core): dosr refuses a file, or a directory of it, that other users can write.
fn check_permissions(findings: &mut Findings, path: &Path) {
    let shown = path.display();
    match fs::metadata(path) {
        Ok(meta) if meta.mode() & 0o002 != 0 => findings.problem(format!(
            "{shown} can be written by other users: dosr refuses it"
        )),
        Ok(meta) if meta.mode() & 0o004 != 0 => findings.note(format!(
            "{shown} can be read by other users: dosr warns about it, `{}` hides it",
            hide_from_others(path, is_immutable(path).unwrap_or(false))
        )),
        Ok(_) => {}
        Err(e) => findings.note(format!("{shown}: {e}")),
    }
    if let Some(dir) = path.parent()
        && fs::metadata(dir).is_ok_and(|meta| meta.mode() & 0o002 != 0)
    {
        findings.problem(format!(
            "{} can be written by other users: dosr refuses the policy files in it",
            dir.display()
        ));
    }
}

/// The command that removes the read permission of other users on `path`: `chmod` fails on an
/// immutable file, whose flag is lifted first, then set again.
fn hide_from_others(path: &Path, immutable: bool) -> String {
    let path = path.display();
    if immutable {
        format!("chattr -i {path} && chmod o-r {path} && chattr +i {path}")
    } else {
        format!("chmod o-r {path}")
    }
}

/// The regular files of the policy at `policy`: the files of a directory, or the file itself.
fn policy_entries(policy: &Path) -> io::Result<Vec<PathBuf>> {
    if policy.is_dir() {
        let mut entries: Vec<PathBuf> = fs::read_dir(policy)?
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_file())
            .collect();
        entries.sort();
        Ok(entries)
    } else {
        Ok(vec![policy.to_path_buf()])
    }
}

/// What the root file says: whether the policy is immutable, and where it is.
fn storage_of(root: &Value, default_policy: &Path) -> (bool, PathBuf) {
    let settings = root.pointer("/storage/settings");
    let immutable = settings
        .and_then(|s| s.get("immutable"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let path = settings
        .and_then(|s| s.get("path"))
        .and_then(Value::as_str)
        .map_or_else(|| default_policy.to_path_buf(), PathBuf::from);
    (immutable, path)
}

fn check_policy(findings: &mut Findings, root: &Path, policy: &Path, installed: bool) {
    match policy_files(root, policy) {
        PolicyFiles::Missing => {
            let message = format!(
                "There is no policy: neither {} nor {}; cargo xtask configure deploys the default one",
                root.display(),
                policy.display()
            );
            if installed {
                findings.problem(message);
            } else {
                findings.note(message);
            }
            return;
        }
        PolicyFiles::PolicyOnly => {
            findings.problem(policy_without_root_file(root, policy));
            return;
        }
        PolicyFiles::RootOnly => findings.note(format!(
            "{} is there without {}: dosr reads the policy that the root file names",
            root.display(),
            policy.display()
        )),
        PolicyFiles::Present => findings.fine(format!(
            "The policy is there: {} and {}",
            root.display(),
            policy.display()
        )),
    }
    check_permissions(findings, root);
    let content = match fs::read(root) {
        Ok(content) => content,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            findings.note(format!(
                "{} can only be read by root: run doctor as root to check the policy files",
                root.display()
            ));
            if let Ok(entries) = policy_entries(policy) {
                for entry in entries {
                    check_permissions(findings, &entry);
                }
            }
            return;
        }
        Err(e) => {
            findings.problem(format!("{}: {e}", root.display()));
            return;
        }
    };
    if RAR_CFG_TYPE.is_cbor() {
        findings.note("The root file is CBOR: doctor does not read it");
        return;
    }
    check_policy_files(findings, root, policy, &content);
}

/// Check the policy files as the root file at `root`, of content `content`, makes dosr read them:
/// at the path that it names (`policy` by default), immutable when it says so.
fn check_policy_files(findings: &mut Findings, root: &Path, policy: &Path, content: &[u8]) {
    let root_value: Value = match serde_json::from_slice(content) {
        Ok(value) => value,
        Err(e) => {
            findings.problem(format!(
                "{} is not valid JSON: {e}; dosr fails with \"Configuration error\"",
                root.display()
            ));
            return;
        }
    };
    let (immutable, named) = storage_of(&root_value, policy);
    if named != policy {
        findings.fine(format!(
            "{} names the policy {}",
            root.display(),
            named.display()
        ));
    }
    let entries = match policy_entries(&named) {
        Ok(entries) if named.exists() => entries,
        Ok(_) => {
            findings.problem(format!(
                "{} names the policy {}, which is not there: dosr fails",
                root.display(),
                named.display()
            ));
            return;
        }
        Err(e) => {
            findings.problem(format!("{}: {e}", named.display()));
            return;
        }
    };
    if entries.is_empty() {
        findings.problem(format!(
            "{} holds no policy file: dosr fails with \"Configuration error\"",
            named.display()
        ));
    }
    for entry in &entries {
        check_permissions(findings, entry);
        if immutable {
            match is_immutable(entry) {
                Ok(true) => {}
                Ok(false) => findings.problem(format!(
                    "{} has no immutable flag, and the root file declares the policy immutable: dosr refuses it (\"Configuration error\" when no file is left); save it with chsr, or `chattr +i` it",
                    entry.display()
                )),
                Err(e) => findings.note(format!(
                    "{}: its immutable flag cannot be read: {e}",
                    entry.display()
                )),
            }
        }
    }
    check_with_chsr(findings);
}

/// The versions of the policy files, as the installed chsr reads them: it knows which versions
/// its dosr reads. Only as root, `--check` writes nothing.
fn check_with_chsr(findings: &mut Findings) {
    let chsr = Path::new(RAR_BIN_PATH).join(CHSR_DEST);
    if !nix::unistd::Uid::effective().is_root() || !chsr.exists() {
        return;
    }
    match Command::new(&chsr).args(["upgrade", "--check"]).output() {
        Ok(output) => {
            let level = if output.status.success() {
                Level::Fine
            } else {
                Level::Note
            };
            for line in String::from_utf8_lossy(&output.stdout).lines() {
                findings.push(level, format!("chsr upgrade --check: {line}"));
            }
            let stderr = String::from_utf8_lossy(&output.stderr);
            if !stderr.trim().is_empty() {
                findings.push(level, format!("chsr upgrade --check: {}", stderr.trim()));
            }
        }
        Err(e) => findings.note(format!("{} cannot be run: {e}", chsr.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use capctl::{Cap, CapSet};

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xtask_doctor_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(path: &Path, content: &str, mode: u32) {
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn test_the_capabilities_that_dosr_needs() {
        assert!(missing_file_caps(!CapSet::empty()).is_empty());
        let mut permitted: CapSet = [Cap::SETPCAP, Cap::SETUID, Cap::DAC_OVERRIDE]
            .into_iter()
            .collect();
        assert!(missing_file_caps(permitted).is_empty());
        permitted.drop(Cap::DAC_OVERRIDE);
        assert_eq!(
            missing_file_caps(permitted),
            ["dac_read_search or dac_override"]
        );
        assert_eq!(missing_file_caps(CapSet::empty()).len(), 3);
    }

    #[test]
    fn test_a_binary_that_another_user_can_replace() {
        let dir = temp_dir("binary");
        let dosr = dir.join("dosr");
        write(&dosr, "", 0o777);
        let mut findings = Findings::default();
        assert!(check_binary(&mut findings, &dosr, true, None));
        assert!(findings.has(Level::Problem, "written by its group or by other users"));
        assert!(findings.has(Level::Problem, "no file capabilities"));
        assert!(findings.has(Level::Fine, "belongs to no package"));
        if !nix::unistd::Uid::effective().is_root() {
            assert!(findings.has(Level::Problem, "not root"));
        }
        let mut findings = Findings::default();
        assert!(!check_binary(&mut findings, &dir.join("chsr"), false, None));
        assert!(findings.0.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_another_dosr_first_in_path() {
        let dir = temp_dir("path");
        let (first, installed_dir) = (dir.join("first"), dir.join("bin"));
        fs::create_dir_all(&first).unwrap();
        fs::create_dir_all(&installed_dir).unwrap();
        let installed = installed_dir.join("dosr");
        write(&installed, "", 0o755);
        let mut findings = Findings::default();
        check_first_in_path(
            &mut findings,
            &[first.clone(), installed_dir.clone()],
            &installed,
        );
        assert_eq!(findings.problems(), 0);
        write(&first.join("dosr"), "", 0o755);
        check_first_in_path(&mut findings, &[first, installed_dir], &installed);
        assert!(findings.has(Level::Problem, "found before"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_the_pam_service_that_pam_reads() {
        let dir = temp_dir("pam");
        let (etc, vendor) = (dir.join("etc-dosr"), dir.join("vendor-dosr"));
        let services = [etc.clone(), vendor.clone()];
        let check = |os: Option<&OsTarget>| {
            let mut findings = Findings::default();
            check_pam_service(&mut findings, &services, os, true);
            findings
        };
        assert!(check(None).has(Level::Problem, "service `other`"));
        // the one of a package, in the directory of the distribution
        write(&vendor, "auth include common-auth\n", 0o644);
        assert!(check(None).has(Level::Note, "not the service that install deploys"));
        // the one of /etc/pam.d comes first
        write(&etc, "", 0o644);
        assert!(check(None).has(Level::Problem, "is empty"));
        write(&etc, PREVIOUS_PAM_CONFIGS[0], 0o644);
        assert!(check(None).has(Level::Problem, "older installer"));
        write(&etc, pam_config(&OsTarget::Debian), 0o644);
        assert!(check(Some(&OsTarget::Debian)).has(Level::Fine, "install deploys"));
        assert!(check(Some(&OsTarget::Fedora)).has(Level::Problem, "another distribution"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_the_hint_for_a_readable_file_lifts_its_immutable_flag() {
        let path = Path::new("/etc/security/rootasrole.json");
        assert_eq!(
            hide_from_others(path, false),
            "chmod o-r /etc/security/rootasrole.json"
        );
        // chmod fails on an immutable file
        assert_eq!(
            hide_from_others(path, true),
            "chattr -i /etc/security/rootasrole.json && chmod o-r /etc/security/rootasrole.json && chattr +i /etc/security/rootasrole.json"
        );
    }

    #[test]
    fn test_the_policy_as_dosr_reads_it() {
        let dir = temp_dir("policy");
        let root = dir.join("rootasrole.json");
        let policy = dir.join("rootasrole.d");
        let check = |installed| {
            let mut findings = Findings::default();
            check_policy(&mut findings, &root, &policy, installed);
            findings
        };
        assert!(check(true).has(Level::Problem, "There is no policy"));
        assert!(check(false).has(Level::Note, "There is no policy"));
        fs::create_dir(&policy).unwrap();
        assert!(check(true).has(Level::Problem, "without"));
        // an empty policy directory
        write(
            &root,
            r#"{"version": "4.3.2", "storage": {"method": "json"}}"#,
            0o600,
        );
        assert!(check(true).has(Level::Problem, "holds no policy file"));
        // a policy file that other users can write, without the flag that the root file asks
        write(&policy.join("default.json"), "{}", 0o646);
        let findings = check(true);
        assert!(findings.has(Level::Problem, "written by other users"));
        assert!(!findings.has(Level::Problem, "immutable flag"));
        write(
            &root,
            r#"{"version": "4.3.2", "storage": {"method": "json", "settings": {"immutable": true}}}"#,
            0o644,
        );
        let findings = check(true);
        // a file without the immutable flag takes chmod
        assert!(findings.has(Level::Note, "read by other users"));
        assert!(findings.has(Level::Note, &format!("`chmod o-r {}`", root.display())));
        // a file system without flags gives a note, one with them a problem
        assert!(
            findings.has(Level::Problem, "no immutable flag")
                || findings.has(Level::Note, "flag cannot be read")
        );
        // a root file that names a policy that is not there
        write(
            &root,
            &format!(
                r#"{{"version": "4.3.2", "storage": {{"settings": {{"path": "{}"}}}}}}"#,
                dir.join("elsewhere.d").display()
            ),
            0o600,
        );
        assert!(check(true).has(Level::Problem, "which is not there"));
        write(&root, "{", 0o600);
        assert!(check(true).has(Level::Problem, "not valid JSON"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_the_storage_of_the_root_file() {
        let default = Path::new("/etc/security/rootasrole.d/");
        let value = serde_json::json!({"storage": {"settings": {"immutable": true, "path": "/srv/policy.d"}}});
        assert_eq!(
            storage_of(&value, default),
            (true, PathBuf::from("/srv/policy.d"))
        );
        // dosr reads a root file without settings as mutable, its policy at the build path
        assert_eq!(
            storage_of(&serde_json::json!({}), default),
            (false, default.to_path_buf())
        );
    }
}
