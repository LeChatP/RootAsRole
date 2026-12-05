use std::collections::HashMap;
use std::env;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use capctl::Cap;
use log::{info, warn};
use nix::unistd::{getresuid, getuid};
use serde_json::Value;

// (Assuming your crate imports remain the same)
use crate::installer::{CHSR_DEST, RAR_BIN_PATH};
use crate::util::{
    ENV_CHECK_LIST, ENV_DEFAULT_BEHAVIOR, ENV_DELETE_LIST, ENV_KEEP_LIST, ENV_OVERRIDE_BEHAVIOR,
    ENV_PATH_ADD_LIST_SLICE, ENV_PATH_BEHAVIOR, ENV_PATH_REMOVE_LIST_SLICE, ENV_SET_LIST, INFO,
    ImmutableLock, Opt, OsTarget, PACKAGE_VERSION, PAM_CONFIG_SERVICE, Policy, RAR_AUTHENTICATION,
    RAR_BOUNDING, RAR_CFG_DATA_PATH, RAR_CFG_IMMUTABLE, RAR_CFG_PATH, RAR_CFG_TYPE,
    RAR_USER_CONSIDERED, RemoteStorageSettings, RootSettings, SEnvOptions, SPathOptions, STimeout,
    SWorkdirSet, TIMEOUT_DURATION, TIMEOUT_MAX_USAGE, TIMEOUT_TYPE, UMASK, WORKDIR_ADD_LIST_SLICE,
    WORKDIR_BEHAVIOR, WORKDIR_FALLBACK, WORKDIR_REMOVE_LIST_SLICE, cap_effective,
    toggle_lock_config,
};

#[derive(Debug)]
pub enum ConfigState {
    Unchanged,
    Modified,
}

impl ConfigState {
    #[must_use]
    pub const fn is_modified(&self) -> bool {
        matches!(self, Self::Modified)
    }
    #[must_use]
    pub const fn is_unchanged(&self) -> bool {
        matches!(self, Self::Unchanged)
    }
}

/// What is at the two paths of the policy: the root file, which tells how to read the policy,
/// and the policy directory (or file) of the build. A former installation may have left one
/// without the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyFiles {
    /// Neither: configure deploys the default policy.
    Missing,
    /// Both, or the root file when it is the policy too.
    Present,
    /// The root file without the policy of the build: dosr reads the policy that the root file
    /// names, there is none if it names no other one.
    RootOnly,
    /// The policy without the root file: dosr cannot read it, every command fails.
    PolicyOnly,
}

/// Whether something is at `path`: a link, even dangling, is something, and so is a path that
/// cannot be looked at.
fn is_there(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

#[must_use]
pub fn policy_files(root: &Path, policy: &Path) -> PolicyFiles {
    let root_there = is_there(root);
    let policy_there = root == policy || is_there(policy);
    match (root_there, policy_there) {
        (false, false) => PolicyFiles::Missing,
        (true, true) => PolicyFiles::Present,
        (true, false) => PolicyFiles::RootOnly,
        (false, true) => PolicyFiles::PolicyOnly,
    }
}

/// Why dosr fails when the policy is there without the root file, and what to do.
#[must_use]
pub fn policy_without_root_file(root: &Path, policy: &Path) -> String {
    format!(
        "{} is there without {}, which tells dosr how to read it (a former uninstall left it): every command of dosr fails. Restore {}, or remove both with `cargo xtask uninstall --apply -c sr` and install again to deploy the default policy",
        policy.display(),
        root.display(),
        root.display()
    )
}

pub fn deploy_config_file() -> Result<ConfigState, anyhow::Error> {
    let cfg_path = Path::new(RAR_CFG_PATH);
    let data_path = Path::new(RAR_CFG_DATA_PATH);

    // 1. Never deploy over a policy, nor beside one that is left without its root file
    match policy_files(cfg_path, data_path) {
        PolicyFiles::Missing => {}
        PolicyFiles::Present => {
            info!("Config file(s) already exist, skipping default deployment.");
            return Ok(ConfigState::Modified);
        }
        PolicyFiles::RootOnly => {
            warn!(
                "{RAR_CFG_PATH} is there without {RAR_CFG_DATA_PATH}: dosr reads the policy that it names, and none if it names no other one (`chsr upgrade --check` lists the policy files)"
            );
            return Ok(ConfigState::Modified);
        }
        PolicyFiles::PolicyOnly => {
            return Err(anyhow::anyhow!(policy_without_root_file(
                cfg_path, data_path
            )));
        }
    }

    info!("Config files do not exist, deploying default configuration...");

    cap_effective(Cap::DAC_OVERRIDE, true).context("Failed to raise DAC_OVERRIDE")?;

    // 2. Wrap the deployment to ensure we drop capabilities even if it fails
    let deploy_result = deploy_default_config();

    cap_effective(Cap::DAC_OVERRIDE, false).context("Failed to lower DAC_OVERRIDE")?;

    deploy_result?;

    Ok(ConfigState::Unchanged)
}

fn set_immutable(config: &mut RootSettings, value: bool) {
    // written in the root file: without it, dosr and chsr take the build default (true), even
    // on a file system without immutable flags; the value was set on a copy before
    config
        .storage
        .settings
        .get_or_insert_with(|| RemoteStorageSettings {
            immutable: None,
            path: None,
            extra_fields: Value::Object(serde_json::Map::new()),
        })
        .immutable = Some(value);

    if !value {
        let roles = config
            .policy
            .extra_fields
            .as_object_mut()
            .expect("Config extra fields should be a JSON object")
            .get_mut("roles")
            .expect("Config should have roles field")
            .as_array_mut()
            .expect("Roles field should be an array");
        for role in roles {
            let tasks = role
                .as_object_mut()
                .expect("Role should be a JSON object")
                .get_mut("tasks");
            if let Some(tasks) = tasks {
                for task in tasks
                    .as_array_mut()
                    .expect("Tasks field should be an array")
                {
                    let cred = task
                        .as_object_mut()
                        .expect("Task shoudl be a JSON object")
                        .get_mut("cred")
                        .expect("Task should have cred field")
                        .as_object_mut()
                        .expect("Cred field should be a JSON object");
                    let caps = cred
                        .get_mut("capabilities")
                        .expect("Cred should have capabilities field");

                    if let Some(caps_obj) = caps.as_object_mut() {
                        if let Some(add) = caps_obj.get_mut("add") {
                            add.as_array_mut()
                                .expect("Add field should be an array")
                                .retain(|x| x != "CAP_LINUX_IMMUTABLE");
                        }
                        if let Some(sub) = caps_obj.get_mut("sub") {
                            sub.as_array_mut()
                                .expect("Sub field should be an array")
                                .retain(|x| x != "CAP_LINUX_IMMUTABLE");
                        }
                    } else if let Some(caps_arr) = caps.as_array_mut() {
                        caps_arr.retain(|x| x != "CAP_LINUX_IMMUTABLE");
                    } else {
                        warn!(
                            "Unsupported capabilities format in config, expected object or array"
                        );
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
fn set_options(content: &mut RootSettings) {
    content.storage.method = RAR_CFG_TYPE;
    if let Some(settings) = &mut content.storage.settings {
        if let Some(path) = &mut settings.path {
            *path = RAR_CFG_DATA_PATH.to_string();
        }
        if let Some(immutable) = &mut settings.immutable {
            *immutable = RAR_CFG_IMMUTABLE;
        }
    }
    content.policy.options = Some(Opt {
        timeout: Some(STimeout {
            type_field: Some(TIMEOUT_TYPE),
            duration: Some(TIMEOUT_DURATION),
            max_usage: TIMEOUT_MAX_USAGE,
            extra_fields: Value::Null,
        }),
        path: Some(SPathOptions {
            default_behavior: ENV_PATH_BEHAVIOR,
            add: Some(
                ENV_PATH_ADD_LIST_SLICE
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect(),
            ),
            sub: if ENV_PATH_REMOVE_LIST_SLICE.len() == 1
                && ENV_PATH_REMOVE_LIST_SLICE[0].is_empty()
            {
                None
            } else {
                Some(
                    ENV_PATH_REMOVE_LIST_SLICE
                        .iter()
                        .copied()
                        .map(std::string::ToString::to_string)
                        .collect(),
                )
            },
            extra_fields: Value::Null,
        }),
        env: Some(SEnvOptions {
            default_behavior: ENV_DEFAULT_BEHAVIOR,
            override_behavior: if ENV_OVERRIDE_BEHAVIOR {
                Some(ENV_OVERRIDE_BEHAVIOR)
            } else {
                None
            },
            keep: Some(
                ENV_KEEP_LIST
                    .iter()
                    .copied()
                    .map(std::string::ToString::to_string)
                    .collect(),
            ),
            check: Some(
                ENV_CHECK_LIST
                    .iter()
                    .copied()
                    .map(std::string::ToString::to_string)
                    .collect(),
            ),
            delete: Some(
                ENV_DELETE_LIST
                    .iter()
                    .copied()
                    .map(std::string::ToString::to_string)
                    .collect(),
            ),
            set: if ENV_SET_LIST.is_empty() {
                HashMap::new()
            } else {
                ENV_SET_LIST
                    .iter()
                    .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                    .collect()
            },
            extra_fields: Value::Null,
        }),
        workdir: Some(SWorkdirSet {
            default_behavior: WORKDIR_BEHAVIOR,
            add: Some(
                WORKDIR_ADD_LIST_SLICE
                    .iter()
                    .map(std::string::ToString::to_string)
                    .collect(),
            ),
            sub: if WORKDIR_REMOVE_LIST_SLICE.len() == 1 && WORKDIR_REMOVE_LIST_SLICE[0].is_empty()
            {
                None
            } else {
                Some(
                    WORKDIR_REMOVE_LIST_SLICE
                        .iter()
                        .copied()
                        .map(std::string::ToString::to_string)
                        .collect(),
                )
            },
            fallback: WORKDIR_FALLBACK
                .as_ref()
                .map(std::string::ToString::to_string),
        }),
        execinfo: Some(INFO),
        umask: Some(UMASK),
        root: Some(RAR_USER_CONSIDERED),
        bounding: Some(RAR_BOUNDING),
        authentication: Some(RAR_AUTHENTICATION),
        extra_fields: Value::Null,
    });
}

/// Policy files are only accessible by their owner: dosr refuses a policy file that other
/// users can write, and warns when they can read it.
fn write_private(path: impl AsRef<Path>, contents: &str) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?
        .write_all(contents.as_bytes())
}

fn deploy_default_config() -> Result<(), anyhow::Error> {
    let user = retrieve_real_user()?;
    let template_content = fs::read_to_string("resources/rootasrole.json")
        .context("Failed to open the template config file")?;

    let template_str = if let Some(user) = user {
        template_content
            .replace("\"ROOTADMINISTRATOR\"", &format!("\"{}\"", user.name))
            .replace("PACKAGE_VERSION", &format!("{PACKAGE_VERSION}"))
    } else {
        warn!("Failed to get the current user from passwd file, using UID instead");
        template_content
            .replace("\"ROOTADMINISTRATOR\"", &format!("{}", getuid().as_raw()))
            .replace("PACKAGE_VERSION", &format!("{PACKAGE_VERSION}"))
    };

    let mut settings = serde_json::from_str::<RootSettings>(&template_str)
        .context("Failed to parse the template config file")?;

    set_options(&mut settings);

    // 3. Handle Immutability
    let is_immutable = if RAR_CFG_IMMUTABLE {
        get_filesystem_type(RAR_CFG_PATH)?.map_or_else(
            || {
                info!("Failed to get filesystem type, removing immutable flag");
                false
            },
            |fs_type| match fs_type.as_str() {
                "ext2" | "ext3" | "ext4" | "xfs" | "btrfs" | "ocfs2" | "jfs" | "reiserfs" => {
                    info!("{fs_type} is compatible for immutability, setting immutable flag");
                    true
                }
                _ => {
                    info!("{fs_type} is not compatible for immutability, removing immutable flag");
                    false
                }
            },
        )
    } else {
        false
    };

    set_immutable(&mut settings, is_immutable);

    // 4. Split policy if paths differ
    if RAR_CFG_PATH != RAR_CFG_DATA_PATH {
        settings.policy.version = Some(PACKAGE_VERSION);
        let policy_path = resolve_policy_path(Path::new(RAR_CFG_DATA_PATH));

        if let Some(parent) = policy_path.parent() {
            fs::create_dir_all(parent)?;
        }

        write_private(
            &policy_path,
            &serde_json::to_string_pretty(&settings.policy)?,
        )
        .context("Failed to write policy config file")?;

        settings.policy = Policy::default(); // Clear it from main config so it doesn't duplicate
    }

    // 5. Write main settings
    if let Some(parent) = Path::new(RAR_CFG_PATH).parent() {
        fs::create_dir_all(parent)?;
    }
    write_private(RAR_CFG_PATH, &serde_json::to_string_pretty(&settings)?)
        .context("Failed to write main config file")?;

    if is_immutable {
        toggle_lock_config(&RAR_CFG_PATH.to_string(), &ImmutableLock::Set)?;
        if RAR_CFG_PATH != RAR_CFG_DATA_PATH {
            // the policy file, and the policy directory itself when there is one
            toggle_lock_config(&RAR_CFG_DATA_PATH.to_string(), &ImmutableLock::Set)?;
        }
    }

    Ok(())
}

/// The file holding the default policy: `default.json` in a policy directory (`*.d`).
fn resolve_policy_path(base_path: &Path) -> PathBuf {
    if base_path.extension().is_some_and(|ext| ext == "d") {
        base_path.join("default.json")
    } else {
        base_path.to_path_buf()
    }
}
/// The PAM services of each distribution, built into xtask: reading them at run time depended on
/// the working directory, which the privileged installer may not even be able to search.
pub const PAM_CONFIGS: &[&str] = &[
    include_str!("../../resources/debian/deb_sr_pam.conf"),
    include_str!("../../resources/rh/rh_sr_pam.conf"),
    include_str!("../../resources/opensuse/opensuse.conf"),
    include_str!("../../resources/arch/arch_sr_pam.conf"),
];

/// The PAM services that an older installer deployed. The Debian one included `common-session`,
/// whose modules for interactive logins (`pam_systemd`, `pam_wtmpdb`) fail at each run, since dosr
/// runs PAM as the caller; sudo includes `common-session-noninteractive`. The Red Hat one included
/// the session stack of `system-auth`, whose `pam_systemd` asks logind for a session at each run
/// and is refused (`CreateSession failed: PermissionDenied`); the session stack is now the one of
/// Fedora's `runuser`.
pub const PREVIOUS_PAM_CONFIGS: &[&str] = &[
    "#%PAM-1.0\n@include common-auth\n@include common-account\n@include common-session\n",
    "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\n\
     password   include      system-auth\nsession    include      system-auth\n",
];

/// Whether `content` is a PAM service that the installer deploys, or that an older one deployed:
/// the administrator did not change it.
#[must_use]
pub fn is_deployed_pam_config(content: &str) -> bool {
    PAM_CONFIGS.contains(&content) || PREVIOUS_PAM_CONFIGS.contains(&content)
}

#[must_use]
pub const fn pam_config(os: &OsTarget) -> &'static str {
    match os {
        OsTarget::Debian | OsTarget::Ubuntu => PAM_CONFIGS[0],
        OsTarget::RedHat | OsTarget::Fedora => PAM_CONFIGS[1],
        OsTarget::OpenSUSE => PAM_CONFIGS[2],
        OsTarget::ArchLinux => PAM_CONFIGS[3],
    }
}

/// Deploy the PAM service of dosr when it is missing, empty, or the one that an older installer
/// deployed: an empty file is what a failed installation left, it is not a configuration of the
/// administrator.
fn deploy_pam_config(os: &OsTarget) -> io::Result<u64> {
    let path = Path::new("/etc/pam.d").join(PAM_CONFIG_SERVICE);
    if fs::metadata(&path).is_ok_and(|meta| meta.len() > 0)
        && !fs::read_to_string(&path)
            .is_ok_and(|content| PREVIOUS_PAM_CONFIGS.contains(&content.as_str()))
    {
        return Ok(0);
    }
    info!("Deploying PAM configuration file");
    let mut pam_conf = File::create(&path)?;
    pam_conf.write_all(pam_config(os).as_bytes())?;
    pam_conf.sync_all()?;
    Ok(0)
}

fn get_filesystem_type<P: AsRef<Path>>(path: P) -> io::Result<Option<String>> {
    let path = path.as_ref();
    let mounts_file = File::open("/proc/mounts")?;
    let reader = BufReader::new(mounts_file);
    let mut longest_mount_point = String::new();
    let mut filesystem_type = None;

    for line_result in reader.lines() {
        let line = line_result?;
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() > 2 {
            let mount_point = fields[1];
            let fs_type = fields[2];
            if path.starts_with(mount_point) && mount_point.len() > longest_mount_point.len() {
                longest_mount_point = mount_point.to_string();
                filesystem_type = Some(fs_type.to_string());
            }
        }
    }

    Ok(filesystem_type)
}

fn retrieve_real_user() -> Result<Option<nix::unistd::User>, anyhow::Error> {
    // if sudo_user is not set, get the real user
    if let Ok(sudo_user) = env::var("SUDO_USER") {
        let user =
            nix::unistd::User::from_name(&sudo_user).context("Failed to get the sudo user")?;
        Ok(user)
    } else {
        let ruid = getresuid()?.real;
        let user = nix::unistd::User::from_uid(ruid).context("Failed to get the real user")?;
        Ok(user)
    }
}

pub fn configure(os: Option<OsTarget>) -> Result<(), anyhow::Error> {
    let os = if let Some(os) = os {
        os
    } else {
        OsTarget::detect()
            .map(|t| {
                info!("Detected OS is : {t}");
                t
            })
            .context("Failed to detect the OS")?
    };
    deploy_pam_config(&os).context("Failed to deploy the PAM configuration file")?;

    if deploy_config_file()?.is_modified() {
        upgrade_policy();
    }
    Ok(())
}

/// Save the existing policy files in the format of the installed version.
fn upgrade_policy() {
    let chsr = Path::new(RAR_BIN_PATH).join(CHSR_DEST);
    if !chsr.exists() {
        info!(
            "{} is not installed, skipping the policy upgrade",
            chsr.display()
        );
        return;
    }
    match std::process::Command::new(&chsr).arg("upgrade").status() {
        Ok(status) if status.success() => {}
        Ok(_) => {
            warn!(
                "Some policy files could not be upgraded, check them with `chsr upgrade --check`"
            );
        }
        Err(e) => warn!("Failed to run {}: {e}", chsr.display()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pam_services_end_with_a_newline() {
        // a line appended to /etc/pam.d/dosr would otherwise be glued to the last one
        for config in PAM_CONFIGS {
            assert!(config.ends_with('\n'), "{config:?}");
        }
    }

    #[test]
    fn test_umask_written_is_the_octal_build_value() {
        // RAR_UMASK is written in octal: for "0022", the policy that configure writes held "026"
        let build = u16::from_str_radix(env!("RAR_UMASK"), 8).unwrap();
        assert_eq!(
            serde_json::to_value(UMASK).unwrap(),
            serde_json::json!(format!("{build:03o}"))
        );
    }

    #[test]
    fn test_debian_service_opens_no_login_session() {
        // pam_systemd and pam_wtmpdb are only in common-session (Session-Interactive-Only)
        let debian = pam_config(&OsTarget::Debian);
        assert!(
            debian
                .lines()
                .any(|l| l == "@include common-session-noninteractive")
        );
        assert!(!debian.lines().any(|l| l == "@include common-session"));
        // the service that an older installer deployed is replaced, and removed by uninstall
        for previous in PREVIOUS_PAM_CONFIGS {
            assert!(!PAM_CONFIGS.contains(previous));
            assert!(is_deployed_pam_config(previous));
        }
        assert!(!is_deployed_pam_config(&format!(
            "{debian}session required pam_limits.so\n"
        )));
    }

    #[test]
    fn test_red_hat_service_opens_no_login_session() {
        // the session stack of system-auth has pam_systemd: the one of runuser has not
        let red_hat = pam_config(&OsTarget::Fedora);
        assert_eq!(red_hat, pam_config(&OsTarget::RedHat));
        let session: Vec<Vec<&str>> = red_hat
            .lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>())
            .filter(|words| words.first() == Some(&"session"))
            .collect();
        assert!(!session.is_empty());
        assert!(!session.iter().any(|words| words.contains(&"include")
            || words.contains(&"substack")
            || words.iter().any(|w| w.starts_with("pam_systemd"))));
        assert!(
            session
                .iter()
                .any(|words| words[1..] == ["required", "pam_unix.so"])
        );
        // the authentication and the account are still those of the system
        for stack in ["auth", "account"] {
            assert!(red_hat.lines().any(|l| {
                l.split_whitespace().collect::<Vec<_>>() == [stack, "include", "system-auth"]
            }));
        }
        // the service that 4.3.1 deployed is replaced, and removed by uninstall
        assert!(PREVIOUS_PAM_CONFIGS.contains(
            &"#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\n\
              password   include      system-auth\nsession    include      system-auth\n"
        ));
    }

    #[test]
    fn test_what_a_former_installation_left_of_the_policy() {
        let dir = std::env::temp_dir().join(format!("xtask_policy_files_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let root = dir.join("rootasrole.json");
        let policy = dir.join("rootasrole.d");
        assert_eq!(policy_files(&root, &policy), PolicyFiles::Missing);
        // what `uninstall -c` left before: the policy directory without the root file
        fs::create_dir(&policy).unwrap();
        assert_eq!(policy_files(&root, &policy), PolicyFiles::PolicyOnly);
        fs::write(&root, "{}").unwrap();
        assert_eq!(policy_files(&root, &policy), PolicyFiles::Present);
        fs::remove_dir(&policy).unwrap();
        assert_eq!(policy_files(&root, &policy), PolicyFiles::RootOnly);
        // a root file that is the policy too
        assert_eq!(policy_files(&root, &root), PolicyFiles::Present);
        // a dangling link is something: nothing is deployed through it
        fs::remove_file(&root).unwrap();
        std::os::unix::fs::symlink(dir.join("nowhere"), &root).unwrap();
        assert_eq!(policy_files(&root, &policy), PolicyFiles::RootOnly);
        let message = policy_without_root_file(&root, &policy);
        assert!(message.contains("uninstall --apply -c"), "{message}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_default_policy_file_of_a_policy_directory() {
        assert_eq!(
            resolve_policy_path(Path::new("/etc/security/rootasrole.d/")),
            PathBuf::from("/etc/security/rootasrole.d/default.json")
        );
        assert_eq!(
            resolve_policy_path(Path::new("/etc/security/rootasrole.json")),
            PathBuf::from("/etc/security/rootasrole.json")
        );
    }

    #[test]
    fn test_set_immutable_writes_the_value() {
        let template = include_str!("../../resources/rootasrole.json")
            .replace("PACKAGE_VERSION", &PACKAGE_VERSION.to_string());
        for value in [true, false] {
            let mut settings: RootSettings = serde_json::from_str(&template).unwrap();
            set_immutable(&mut settings, value);
            let written = serde_json::to_value(&settings).unwrap();
            assert_eq!(written["storage"]["settings"]["immutable"], value);
        }
    }
}
