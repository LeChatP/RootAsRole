use std::{
    cell::RefCell,
    ffi::{CStr, CString},
    io,
};

use capctl::Cap;
use nix::sys::{
    resource::{Resource, setrlimit},
    stat::{Mode, umask},
};
use rootasrole_core::{
    database::options::SBounding,
    util::{activates_no_new_privs, with_privileges},
};
use rootasrole_exec::orchestrator::{Orchestrator, PreExecContext, PreExecStep, Stage};

use crate::{coredump::CoreLimit, finder::de::cred::CredOwnedData};

struct PreExecConfig {
    /// The core limit of the caller, for the command: dosr runs without core dumps.
    core_limit: Option<CoreLimit>,
    umask: u16,
    cred: CredOwnedData,
    bounding: SBounding,
    set_no_new_privs: bool,
    workdir: Workdir,
}

/// Where the command starts, prepared before the fork, so that the child does not allocate.
#[derive(Debug, Default)]
pub struct Workdir {
    /// The directory to enter, else the command starts in the current one.
    pub path: Option<CString>,
    /// The device and inode of the directories where the command may not start (the `sub` list
    /// of the task), when the user chooses the directory: whatever name reaches them.
    pub excluded: Vec<FileId>,
}

/// A file, by its device and inode.
pub type FileId = (u64, u64);

/// The device and inode of `path`, from the current directory. An empty path names no file.
pub fn file_id(path: &CStr) -> io::Result<FileId> {
    file_id_at(path, 0)
}

/// The device and inode of the current directory itself: no name is looked up, and no
/// permission is needed.
fn current_dir_id() -> io::Result<FileId> {
    file_id_at(c"", libc::AT_EMPTY_PATH)
}

/// fstatat(2) from the current directory, with `flags`, in its large-file version: on a 32-bit
/// target, the other one has a 32-bit inode, and fails with EOVERFLOW on an inode number above
/// 2^32, which XFS, NFS or btrfs can give. It only calls fstatat(2), so the child can call it
/// before the exec.
fn file_id_at(path: &CStr, flags: libc::c_int) -> io::Result<FileId> {
    let mut stat = std::mem::MaybeUninit::<libc::stat64>::uninit();
    // SAFETY: `path` is a C string, and `stat` is valid for writes
    let res = unsafe { libc::fstatat64(libc::AT_FDCWD, path.as_ptr(), stat.as_mut_ptr(), flags) };
    if res != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatat64 succeeded, so it filled `stat`
    let stat = unsafe { stat.assume_init() };
    Ok((stat.st_dev, stat.st_ino))
}

thread_local! {
    static PRE_EXEC_CONFIG: RefCell<Option<PreExecConfig>> = const { RefCell::new(None) };
}

pub fn configure_pre_exec(
    core_limit: Option<CoreLimit>,
    umask: u16,
    cred: CredOwnedData,
    bounding: SBounding,
    set_no_new_privs: bool,
    workdir: Workdir,
) {
    PRE_EXEC_CONFIG.with(|cfg| {
        *cfg.borrow_mut() = Some(PreExecConfig {
            core_limit,
            umask,
            cred,
            bounding,
            set_no_new_privs,
            workdir,
        });
    });
}

/// The core limit of the caller, given back to the command before the credentials change.
/// Raising the hard limit back takes `CAP_SYS_RESOURCE`: without it, the command dumps no core
/// either.
pub unsafe fn restore_core_limit_step(_: PreExecContext) -> io::Result<()> {
    PRE_EXEC_CONFIG.with(|cfg| {
        if let Some((soft, hard)) = cfg.borrow().as_ref().and_then(|cfg| cfg.core_limit) {
            let _ = with_privileges(&[Cap::SYS_RESOURCE], || {
                setrlimit(Resource::RLIMIT_CORE, soft, hard).map_err(io::Error::from)
            });
        }
        Ok(())
    })
}

pub unsafe fn set_umask_step(_: PreExecContext) -> io::Result<()> {
    PRE_EXEC_CONFIG.with(|cfg| {
        if let Some(cfg) = cfg.borrow().as_ref() {
            umask(Mode::from_bits_truncate(u32::from(cfg.umask)));
        }
        Ok(())
    })
}

pub unsafe fn set_credentials_step(_: PreExecContext) -> io::Result<()> {
    PRE_EXEC_CONFIG.with(|cfg| {
        if let Some(cfg) = cfg.borrow().as_ref() {
            crate::setuid_setgid(&cfg.cred)
                .map_err(|e| io::Error::other(format!("Failed to set uid/gid: {e}")))?;
        }
        Ok(())
    })
}

pub unsafe fn set_capabilities_step(_: PreExecContext) -> io::Result<()> {
    PRE_EXEC_CONFIG.with(|cfg| {
        if let Some(cfg) = cfg.borrow().as_ref() {
            crate::set_capabilities(&cfg.cred, cfg.bounding)
                .map_err(|e| io::Error::other(format!("Failed to set capabilities: {e}")))?;
        }
        Ok(())
    })
}

/// Enter the working directory as the target user. A directory that the target cannot enter,
/// or that the task excludes, ends the child, which says why, and the command does not start.
///
/// An error returned here would reach dosr as the errno of an exec that failed, and be shown as
/// the command's. The path is not shown: it can be the `fallback` of the policy. The granted
/// execution logged before has it.
///
/// The policy compared the name of the directory with the `sub` list; the directory entered is
/// compared here, so that `..`, a symbolic link or a bind mount does not reach an excluded one
/// under another name. The directory is the one that the command gets: no name is looked up
/// again between the check and the exec.
pub unsafe fn set_workdir_step(_: PreExecContext) -> io::Result<()> {
    PRE_EXEC_CONFIG.with(|cfg| {
        let cfg = cfg.borrow();
        let Some(workdir) = cfg.as_ref().map(|cfg| &cfg.workdir) else {
            return Ok(());
        };
        if let Some(path) = &workdir.path
            && let Err(errno) = nix::unistd::chdir(path.as_c_str())
        {
            end_child(&[
                b"dosr: cannot enter the working directory: ",
                errno.desc().as_bytes(),
            ]);
        }
        if !workdir.excluded.is_empty() && !current_dir_is_none_of(&workdir.excluded) {
            // the same answer as a refusal of the policy, which dosr does not explain
            end_child(&[b"dosr: Permission denied"]);
        }
        Ok(())
    })
}

/// Whether the current directory is none of `excluded`, compared by device and inode. A
/// directory that cannot be identified is not allowed.
fn current_dir_is_none_of(excluded: &[FileId]) -> bool {
    current_dir_id().is_ok_and(|dir| !excluded.contains(&dir))
}

/// Write `message` and a newline on the error output, and end the child before the exec, with
/// exit code 1. write(2), static messages and _exit(2) are async-signal-safe.
fn end_child(message: &[&[u8]]) -> ! {
    let stderr = io::stderr();
    for part in message {
        let _ = nix::unistd::write(&stderr, part);
    }
    let _ = nix::unistd::write(&stderr, b"\n");
    // SAFETY: _exit ends the child at once, without running any destructor or atexit handler of
    // dosr, of which this forked child is a copy
    unsafe { libc::_exit(1) }
}

pub unsafe fn set_no_new_privs_step(_: PreExecContext) -> io::Result<()> {
    PRE_EXEC_CONFIG.with(|cfg| {
        if cfg
            .borrow()
            .as_ref()
            .is_some_and(|cfg| cfg.set_no_new_privs)
        {
            activates_no_new_privs()
                .map_err(|e| io::Error::other(format!("Failed to set no_new_privs: {e}")))?;
        }
        Ok(())
    })
}

pub unsafe fn close_fds_step(_: PreExecContext) -> io::Result<()> {
    crate::close_restrictive_fds()
}

pub const RESTORE_CORE_LIMIT_STEP: PreExecStep = PreExecStep {
    stage: Stage::LIMITS,
    run: restore_core_limit_step,
};

pub const SET_UMASK_STEP: PreExecStep = PreExecStep {
    stage: Stage::UMASK,
    run: set_umask_step,
};

pub const SET_CREDENTIALS_STEP: PreExecStep = PreExecStep {
    stage: Stage::PRIV_DROP,
    run: set_credentials_step,
};

pub const SET_CAPABILITIES_STEP: PreExecStep = PreExecStep {
    stage: Stage::CAPS,
    run: set_capabilities_step,
};

pub const SET_WORKDIR_STEP: PreExecStep = PreExecStep {
    stage: Stage::WORKDIR,
    run: set_workdir_step,
};

pub const CLOSE_FDS_STEP: PreExecStep = PreExecStep {
    stage: Stage::FD_CLEANUP,
    run: close_fds_step,
};

pub const SET_NO_NEW_PRIVS_STEP: PreExecStep = PreExecStep {
    stage: Stage::LOCKDOWN,
    run: set_no_new_privs_step,
};

pub static PRE_EXEC_STEPS: &[PreExecStep] = &[
    RESTORE_CORE_LIMIT_STEP,
    SET_UMASK_STEP,
    SET_CREDENTIALS_STEP,
    SET_CAPABILITIES_STEP,
    SET_WORKDIR_STEP,
    CLOSE_FDS_STEP,
    SET_NO_NEW_PRIVS_STEP,
    #[cfg(feature = "landlock")]
    crate::finder::api::landlock::LANDLOCK_STEP,
];

pub static PRE_EXEC_ORCHESTRATOR: Orchestrator = Orchestrator::new(PRE_EXEC_STEPS);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finder::de::cred::CredOwnedData;
    use rootasrole_core::database::options::SBounding;
    use std::path::Path;

    #[test]
    fn pre_exec_steps_are_ordered_and_stable() {
        configure_pre_exec(
            None,
            0o022,
            CredOwnedData::default(),
            SBounding::Ignore,
            false,
            Workdir::default(),
        );

        // the core limit of the caller is given back while the child can still raise it
        assert_eq!(RESTORE_CORE_LIMIT_STEP.stage, Stage::LIMITS);
        assert!(Stage::LIMITS < Stage::PRIV_DROP);
        assert_eq!(SET_UMASK_STEP.stage, Stage::UMASK);
        assert_eq!(SET_CREDENTIALS_STEP.stage, Stage::PRIV_DROP);
        assert_eq!(SET_CAPABILITIES_STEP.stage, Stage::CAPS);
        // the working directory is entered as the target user
        assert_eq!(SET_WORKDIR_STEP.stage, Stage::WORKDIR);
        assert!(Stage::WORKDIR > Stage::PRIV_DROP && Stage::WORKDIR > Stage::CAPS);
        assert_eq!(CLOSE_FDS_STEP.stage, Stage::FD_CLEANUP);
        assert_eq!(SET_NO_NEW_PRIVS_STEP.stage, Stage::LOCKDOWN);

        let stages: Vec<_> = PRE_EXEC_STEPS
            .iter()
            .map(|step| step.stage.order())
            .collect();
        assert!(stages.windows(2).all(|pair| pair[0] <= pair[1]));

        #[cfg(feature = "landlock")]
        assert_eq!(stages.last().copied(), Some(Stage::LOCKDOWN.order()));

        #[cfg(not(feature = "landlock"))]
        assert_eq!(stages, vec![40, 45, 50, 55, 60, 65, 70]);
    }

    /// The exit status and the error output of `/usr/bin/true`, started after the workdir step
    /// with `workdir`.
    fn true_in(workdir: &str) -> (Option<i32>, String) {
        true_excluding(Some(workdir), &[])
    }

    /// `true_in` `workdir`, or the current directory, with the directories `excluded`.
    fn true_excluding(workdir: Option<&str>, excluded: &[&Path]) -> (Option<i32>, String) {
        use std::os::unix::{fs::MetadataExt, process::CommandExt};
        let excluded = excluded
            .iter()
            .map(|dir| {
                let metadata = std::fs::metadata(dir).unwrap();
                (metadata.dev(), metadata.ino())
            })
            .collect();
        configure_pre_exec(
            None,
            0o022,
            CredOwnedData::default(),
            SBounding::Ignore,
            false,
            Workdir {
                path: workdir.map(|dir| CString::new(dir).unwrap()),
                excluded,
            },
        );
        let mut command = std::process::Command::new("/usr/bin/true");
        // SAFETY: the step only calls chdir, fstatat64, write and _exit in the child
        unsafe {
            command.pre_exec(|| set_workdir_step(PreExecContext::empty()));
        }
        let output = command.output().unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    // a directory that cannot be entered is said, not taken for an error of the command
    #[test]
    fn a_working_directory_that_cannot_be_entered_is_said_and_nothing_starts() {
        assert_eq!(true_in("/"), (Some(0), String::new()));
        assert_eq!(
            true_in("/rar-no-such-directory"),
            (
                Some(1),
                "dosr: cannot enter the working directory: No such file or directory\n".to_string()
            )
        );
    }

    // an excluded directory is refused under any name that reaches it, and as the current
    // directory: the policy only compared names
    #[test]
    fn an_excluded_working_directory_is_refused_under_any_name() {
        let refused = (Some(1), "dosr: Permission denied\n".to_string());
        let dir = std::env::temp_dir().join(format!("rar-excluded-{}", std::process::id()));
        let excluded = dir.join("excluded");
        let link = dir.join("link");
        std::fs::create_dir_all(&excluded).unwrap();
        std::os::unix::fs::symlink(&excluded, &link).unwrap();
        let in_dir = |name: &Path| true_excluding(name.to_str(), &[&excluded]);
        assert_eq!(in_dir(&excluded), refused);
        assert_eq!(in_dir(&link), refused);
        assert_eq!(in_dir(&dir.join("excluded/../excluded/.")), refused);
        assert_eq!(in_dir(&dir), (Some(0), String::new()));
        // the current directory, without a directory to enter
        let current = std::env::current_dir().unwrap();
        assert_eq!(true_excluding(None, &[&current]), refused);
        assert_eq!(true_excluding(None, &[&excluded]), (Some(0), String::new()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    // the policy can hold an empty name: it excludes no directory, not the current one; and the
    // identity of a directory is the one that std gives, with the 64-bit inode
    #[test]
    fn file_ids_are_those_of_std_and_an_empty_name_has_none() {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            file_id(c"").map_err(|e| e.kind()),
            Err(io::ErrorKind::NotFound)
        );
        let current = std::fs::metadata(".").unwrap();
        assert_eq!(current_dir_id().unwrap(), (current.dev(), current.ino()));
        let root = std::fs::metadata("/").unwrap();
        assert_eq!(file_id(c"/").unwrap(), (root.dev(), root.ino()));
    }
}
