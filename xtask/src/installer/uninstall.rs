//! `cargo xtask uninstall`: removes what `cargo xtask install` put in place, and with `-c` the
//! PAM service and the policy, whatever they hold.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use anyhow::anyhow;
use log::{info, warn};

use crate::{
    configure::is_deployed_pam_config,
    installer::dependencies,
    util::{
        ImmutableLock, PAM_CONFIG_SERVICE, RAR_CFG_DATA_PATH, RAR_CFG_PATH, get_os,
        toggle_lock_config,
    },
};

use super::{UninstallOptions, installed_files};

/// A path to remove.
struct Target {
    path: PathBuf,
    /// A file of the policy: its immutable flags are lifted before it is removed
    immutable: bool,
}

/// What became of a path to remove.
#[derive(Debug)]
enum Removal {
    Removed,
    /// Nothing was there: a former uninstall removed it, or install never put it
    Absent,
    /// A package owns it: its package manager removes it
    Packaged(String),
    Failed(String),
}

/// The package that owns a path, `Ok(None)` for none.
type Owner<'a> = dyn Fn(&Path) -> Result<Option<String>, anyhow::Error> + 'a;

/// Remove the file, or the directory and what it holds, at `target`, unless a package owns it.
/// A symbolic link is removed, never followed.
fn remove(target: &Target, owner: &Owner<'_>) -> Removal {
    let path = target.path.as_path();
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Removal::Absent,
        Err(e) => return Removal::Failed(e.to_string()),
    };
    match owner(path) {
        Ok(Some(package)) => return Removal::Packaged(package),
        Ok(None) => {}
        // a file of a package must not be removed: one that cannot be checked is kept
        Err(e) => return Removal::Failed(format!("{e:#}, it is kept")),
    }
    // a file system without flags cannot lift them: the removal is tried anyway
    let unlock = if target.immutable && !meta.file_type().is_symlink() {
        toggle_lock_config(&path, &ImmutableLock::Unset).err()
    } else {
        None
    };
    let removed = if meta.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    match removed {
        Ok(()) => Removal::Removed,
        Err(e) if e.kind() == io::ErrorKind::NotFound => Removal::Absent,
        Err(e) => Removal::Failed(unlock.map_or_else(
            || e.to_string(),
            |unlock| format!("{e}, and its immutable flags could not be removed: {unlock}"),
        )),
    }
}

/// Log what became of `path`: whether it failed.
fn report(path: &Path, removal: &Removal) -> bool {
    match removal {
        Removal::Removed => info!("Removed {}", path.display()),
        Removal::Absent => info!("{} is not there", path.display()),
        Removal::Packaged(package) => warn!(
            "{} belongs to the package {package}, it is left to the package manager",
            path.display()
        ),
        Removal::Failed(e) => warn!("{}: {e}", path.display()),
    }
    matches!(removal, Removal::Failed(_))
}

/// What uninstall removes, with `clean_config`, or only what install put unchanged. Read before
/// anything is removed.
fn targets(clean_config: bool) -> Vec<Target> {
    let mut targets: Vec<Target> = installed_files()
        .into_iter()
        .map(|path| Target {
            path,
            immutable: false,
        })
        .collect();
    let pam = Path::new("/etc/pam.d").join(PAM_CONFIG_SERVICE);
    // the PAM service is removed if it is one that the installer deployed
    let deployed = fs::read_to_string(&pam).is_ok_and(|content| is_deployed_pam_config(&content));
    if clean_config || deployed {
        targets.push(Target {
            path: pam,
            immutable: false,
        });
    } else if pam.exists() {
        info!(
            "{} is kept: it is not the one that install deploys, -c removes it",
            pam.display()
        );
    }
    if clean_config {
        targets.push(Target {
            path: RAR_CFG_PATH.into(),
            immutable: true,
        });
        if RAR_CFG_DATA_PATH != RAR_CFG_PATH {
            targets.push(Target {
                path: RAR_CFG_DATA_PATH.into(),
                immutable: true,
            });
        }
    }
    targets
}

/// The package owner of a path on this system. On a system that xtask does not know, no package
/// is checked.
fn package_owner() -> Box<Owner<'static>> {
    match get_os(None) {
        Ok(os) => Box::new(move |path: &Path| dependencies::package_owner(&os, path)),
        Err(e) => {
            warn!("{e:#}: the files are removed without checking whether a package owns them");
            Box::new(|_: &Path| Ok(None))
        }
    }
}

fn uninstall_targets(targets: &[Target], owner: &Owner<'_>) -> Result<(), anyhow::Error> {
    let failed = targets
        .iter()
        .filter(|target| report(&target.path, &remove(target, owner)))
        .count();
    if failed > 0 {
        return Err(anyhow!(
            "{failed} path(s) could not be removed, see the warnings above"
        ));
    }
    Ok(())
}

pub fn uninstall(opts: &UninstallOptions) -> Result<(), anyhow::Error> {
    if opts.kind.is_all() || opts.kind.is_sr() {
        uninstall_targets(&targets(opts.clean_config), &*package_owner())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("xtask_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn target(path: PathBuf) -> Target {
        Target {
            path,
            immutable: false,
        }
    }

    #[expect(clippy::unnecessary_wraps, reason = "the signature of an Owner")]
    fn no_package(_: &Path) -> Result<Option<String>, anyhow::Error> {
        Ok(None)
    }

    #[test]
    fn test_remove_files_directories_and_links() {
        let dir = temp_dir("uninstall_remove");
        let file = dir.join("dosr");
        fs::write(&file, "").unwrap();
        assert!(matches!(
            remove(&target(file.clone()), &no_package),
            Removal::Removed
        ));
        assert!(!file.exists());
        // a second run finds nothing, which is not a failure
        assert!(matches!(
            remove(&target(file.clone()), &no_package),
            Removal::Absent
        ));
        assert!(!report(&file, &Removal::Absent));
        // the policy directory goes with what it holds
        let policy = dir.join("rootasrole.d");
        fs::create_dir(&policy).unwrap();
        fs::write(policy.join("default.json"), "{}").unwrap();
        assert!(matches!(
            remove(&target(policy.clone()), &no_package),
            Removal::Removed
        ));
        assert!(!policy.exists());
        // a link is removed, what it points to is kept
        let kept = dir.join("kept");
        fs::create_dir(&kept).unwrap();
        fs::write(kept.join("default.json"), "{}").unwrap();
        let link = dir.join("link.d");
        std::os::unix::fs::symlink(&kept, &link).unwrap();
        assert!(matches!(
            remove(
                &Target {
                    path: link.clone(),
                    immutable: true
                },
                &no_package
            ),
            Removal::Removed
        ));
        assert!(link.symlink_metadata().is_err());
        assert!(kept.join("default.json").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_a_file_of_a_package_is_kept() {
        let dir = temp_dir("uninstall_packaged");
        let file = dir.join("dosr");
        fs::write(&file, "").unwrap();
        let packaged = |_: &Path| Ok(Some("rootasrole".to_string()));
        assert!(matches!(
            remove(&target(file.clone()), &packaged),
            Removal::Packaged(package) if package == "rootasrole"
        ));
        assert!(file.exists());
        // a package database that cannot be queried keeps the file, and fails
        let unknown = |_: &Path| Err(anyhow!("no database"));
        let removal = remove(&target(file.clone()), &unknown);
        assert!(matches!(removal, Removal::Failed(_)));
        assert!(report(&file, &removal));
        assert!(file.exists());
        // nothing there needs no query
        assert!(matches!(
            remove(&target(dir.join("chsr")), &unknown),
            Removal::Absent
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_uninstall_fails_when_a_path_is_not_removed() {
        let dir = temp_dir("uninstall_failed");
        let locked = dir.join("locked");
        fs::create_dir(&locked).unwrap();
        let file = locked.join("dosr");
        fs::write(&file, "").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
        let targets = [target(file.clone()), target(dir.join("chsr"))];
        let result = uninstall_targets(&targets, &no_package);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        // root removes it anyway: the tests may run as root
        if file.exists() {
            assert!(result.is_err());
        }
        // only nothing there: no failure
        assert!(uninstall_targets(&[target(dir.join("chsr"))], &no_package).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_clean_config_removes_the_whole_policy() {
        let paths: Vec<PathBuf> = targets(true).into_iter().map(|t| t.path).collect();
        assert!(paths.contains(&PathBuf::from(RAR_CFG_PATH)));
        // -c lifted the flags of the policy directory, removed only the root file, and the next
        // installation kept the directory without its root file
        assert!(paths.contains(&PathBuf::from(RAR_CFG_DATA_PATH)));
        let paths: Vec<PathBuf> = targets(false).into_iter().map(|t| t.path).collect();
        assert!(!paths.contains(&PathBuf::from(RAR_CFG_PATH)));
        assert!(!paths.contains(&PathBuf::from(RAR_CFG_DATA_PATH)));
    }
}
