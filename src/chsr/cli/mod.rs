pub mod data;
#[cfg(not(tarpaulin_include))]
#[cfg(feature = "editor")]
pub mod editor;
pub mod pair;
pub mod process;
//TODO: UI miri tests
#[cfg(not(tarpaulin_include))]
pub mod usage;

use std::{error::Error, path::PathBuf};

use bon::builder;
use data::{Cli, InputAction, Inputs, Rule};

use landlock::RulesetStatus;
use log::{debug, warn};
use pair::recurse_pair;
use pest::Parser;
use process::{EditorTarget, editor_target, process_input};
use rootasrole_core::file::FileSettings;
use usage::print_usage;

use crate::{cli::editor::start_editing, util::escape_parser_string_vec};

/// What chsr does without the policy: print the usage for `--help`, or when the arguments
/// cannot be parsed. `None` when the arguments need the policy, which chsr then reads.
pub fn usage_without_policy<I, S>(args: I) -> Option<Result<bool, Box<dyn Error>>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args = escape_parser_string_vec(args);
    let pairs = match Cli::parse(Rule::cli, &args) {
        Ok(pairs) => pairs,
        Err(e) => return Some(print_usage(e)),
    };
    let mut inputs = Inputs::default();
    for pair in pairs {
        if let Err(e) = recurse_pair(pair, &mut inputs) {
            return Some(Err(e));
        }
    }
    (inputs.action == InputAction::Help).then(|| {
        usage::help();
        Ok(false)
    })
}

/// How `chsr upgrade` opens the policy: it writes nothing with `--check`, nor when it upgrades
/// for the current version and every file is up to date (see [`upgrade_access`]).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum UpgradeAccess {
    /// `--check`: the files are only read.
    Read,
    /// For the current version: read first, opened for writing only if a file is to upgrade.
    ReadFirst,
    /// `--to` an older version: the files are written.
    Write,
}

/// How the command `args` opens the policy, when it is `chsr upgrade`: an upgrade of the package
/// that runs without `CAP_LINUX_IMMUTABLE`, through dosr, cannot open an immutable policy for
/// writing, and needs not when it is up to date. `None` for another command, or invalid
/// arguments, which `main` reports.
pub fn upgrade_access<I, S>(args: I) -> Option<UpgradeAccess>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args = escape_parser_string_vec(args);
    let pairs = Cli::parse(Rule::cli, &args).ok()?;
    let mut inputs = Inputs::default();
    for pair in pairs {
        recurse_pair(pair, &mut inputs).ok()?;
    }
    if inputs.action != InputAction::Upgrade {
        return None;
    }
    // the same choice as process::upgrade between the current version and an older one
    let current = rootasrole_core::PACKAGE_VERSION.to_string();
    Some(if inputs.upgrade_check {
        UpgradeAccess::Read
    } else if inputs.upgrade_to.as_ref().is_none_or(|to| *to == current) {
        UpgradeAccess::ReadFirst
    } else {
        UpgradeAccess::Write
    })
}

#[builder]
pub fn main<I, S>(
    #[builder(start_fn)] storage: &mut FileSettings,
    #[builder(start_fn)] args: I,
    #[builder(default = &RulesetStatus::NotEnforced)] ruleset: &RulesetStatus,
    folder: Option<&PathBuf>,
) -> Result<bool, Box<dyn Error>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let args = escape_parser_string_vec(args);
    let args = Cli::parse(Rule::cli, &args);
    let args = match args {
        Ok(v) => v,
        Err(e) => {
            return print_usage(e);
        }
    };
    let mut inputs = Inputs::default();
    for pair in args {
        recurse_pair(pair, &mut inputs)?;
    }
    debug!("Inputs : {inputs:?}");
    if inputs.editor {
        if ruleset == &RulesetStatus::NotEnforced {
            return Err("Editor mode requires landlock to be enforced.".into());
        }
        // the copy that the editor opens is always in the temporary folder, which Landlock allows
        let folder = folder.ok_or("the editor needs a temporary folder")?;
        if inputs.editor_type.is_some() {
            warn!("--type is ignored: chsr editor edits a file of the policy, in its format");
        }
        return match editor_target(storage, inputs.editor_path.as_deref())? {
            EditorTarget::Root => {
                // other storage settings must name a policy that loads, in their format
                let storage_check = storage.storage_check();
                start_editing(folder, &mut *storage.get_root_mut(), |root| {
                    storage_check.check(&root.storage)
                })
            }
            EditorTarget::Policy(policy) => {
                start_editing(folder, &mut *policy.borrow_mut(), |_| Ok(()))
            }
        };
    }
    process_input(storage, inputs)
}

#[cfg(test)]
mod locality;

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, fs, rc::Rc};

    use indexmap::IndexSet;
    use jiff::SignedDuration;
    use rootasrole_core::{
        RemoteStorageSettings, SettingsContent,
        database::{
            actor::{SActor, SGroups},
            options::*,
            structs::{SCredentials, *},
        },
        file::RootSettings,
        util::StorageMethod,
    };
    use serde_json::{Map, Value};

    use crate::util::RAR_CFG_PATH;

    use super::*;
    use capctl::Cap;
    use log::error;
    use test_log::test;

    pub struct Defer<F: FnOnce()>(Option<F>);

    impl<F: FnOnce()> Defer<F> {
        pub fn new(f: F) -> Self {
            Self(Some(f))
        }
    }

    impl<F: FnOnce()> Drop for Defer<F> {
        fn drop(&mut self) {
            if let Some(f) = self.0.take() {
                f();
            }
        }
    }

    pub fn defer<F: FnOnce()>(f: F) -> Defer<F> {
        Defer::new(f)
    }

    // Test helper functions
    struct TestContext {
        settings: FileSettings,
        role_index: usize,
        task_index: usize,
    }

    impl TestContext {
        fn new(name: &str) -> (Self, Defer<impl FnOnce()>) {
            let defer = setup(name);
            let path = format!("{RAR_CFG_PATH}.{name}");
            let settings = FileSettings::write_all(path.clone(), path, StorageMethod::JSON)
                .expect("should work");
            (
                Self {
                    settings,
                    role_index: 0,
                    task_index: 0,
                },
                defer,
            )
        }

        fn run_command(&mut self, command: &str) -> Result<bool, Box<dyn Error>> {
            main(&mut self.settings, command.split(' '))
                .call()
                .inspect_err(|e| error!("{e}"))
                .inspect(|e| debug!("{e}"))
        }

        fn assert_command_success(&mut self, command: &str) {
            assert!(self.run_command(command).expect("Command should not fail"));
        }

        fn assert_command_no_change(&mut self, command: &str) {
            assert!(!self.run_command(command).expect("Command should not fail"));
        }

        fn opt(&self, level: Level) -> Rc<RefCell<Opt>> {
            match level {
                Level::Task => {
                    let task = self.task();
                    let task_ref = task.as_ref().borrow();
                    task_ref.options.as_ref().unwrap().clone()
                }
                Level::Role => {
                    let role = self.role();
                    let role_ref = role.as_ref().borrow();
                    role_ref.options.as_ref().unwrap().clone()
                }
                Level::Global => {
                    let settings_ref = self.settings.get_root();
                    let config_ref = settings_ref.config.as_ref().borrow();
                    config_ref.options.as_ref().unwrap().clone()
                }
                _ => panic!("Invalid level"),
            }
        }

        fn get_role(&self, role_index: usize) -> Rc<RefCell<SRole>> {
            let settings_ref = self.settings.get_root();
            let config_ref = settings_ref.config.as_ref().borrow();
            config_ref[role_index].clone()
        }

        fn get_task(&self, role_index: usize, task_index: usize) -> Rc<RefCell<STask>> {
            let settings_ref = self.get_role(role_index);
            let role_ref = settings_ref.as_ref().borrow();
            role_ref.tasks[task_index].clone()
        }

        fn role(&self) -> Rc<RefCell<SRole>> {
            self.get_role(self.role_index)
        }

        fn task(&self) -> Rc<RefCell<STask>> {
            self.get_task(self.role_index, self.task_index)
        }

        fn with_role_actors<F, R>(&self, f: F) -> R
        where
            F: FnOnce(&Vec<SActor>) -> R,
        {
            let settings_ref = self.role();
            let role_ref = settings_ref.as_ref().borrow();
            f(&role_ref.actors)
        }

        fn assert_actor_exists(&self, actor: &SActor) {
            self.with_role_actors(|actors| {
                assert!(actors.contains(actor));
            });
        }

        fn assert_actor_not_exists(&self, actor: &SActor) {
            self.with_role_actors(|actors| {
                assert!(!actors.contains(actor));
            });
        }

        fn task_count(&self) -> usize {
            self.role().as_ref().borrow().tasks.len()
        }

        fn with_task_commands<F, R>(&self, f: F) -> R
        where
            F: FnOnce(&SCommands) -> R,
        {
            let settings_ref = self.task();
            let task_ref = settings_ref.as_ref().borrow();
            f(&task_ref.commands)
        }

        fn with_task_capabilities<F, R>(&self, f: F) -> R
        where
            F: FnOnce(Option<&SCapabilities>) -> R,
        {
            let settings_ref = self.task();
            let task_ref = settings_ref.as_ref().borrow();
            f(task_ref.cred.capabilities.as_ref())
        }

        fn assert_command_default_behavior(&self, expected: Option<SetBehavior>) {
            self.with_task_commands(|commands| {
                assert_eq!(commands.default, expected);
            });
        }

        fn assert_command_contains(&self, command: &SCommand) {
            self.with_task_commands(|commands| {
                assert!(commands.add.contains(command));
            });
        }

        fn assert_command_not_contains(&self, command: &SCommand) {
            self.with_task_commands(|commands| {
                assert!(!commands.add.contains(command));
            });
        }

        fn assert_command_blacklist_contains(&self, command: &SCommand) {
            self.with_task_commands(|commands| {
                assert!(commands.sub.contains(command));
            });
        }

        fn assert_command_blacklist_not_contains(&self, command: &SCommand) {
            self.with_task_commands(|commands| {
                assert!(!commands.sub.contains(command));
            });
        }

        fn run_command_vec(&mut self, args: Vec<&str>) -> Result<bool, Box<dyn Error>> {
            main(&mut self.settings, args)
                .call()
                .inspect_err(|e| error!("{e}"))
                .inspect(|e| debug!("{e}"))
        }

        fn assert_command_vec_success(&mut self, args: Vec<&str>) {
            assert!(self.run_command_vec(args).expect("Command should not fail"));
        }

        fn assert_capability_default_behavior_is_none(&self) {
            self.with_task_capabilities(|caps| {
                assert!(caps.unwrap().default_behavior.is_none());
            });
        }

        fn assert_capability_has(&self, cap: Cap) {
            self.with_task_capabilities(|caps| {
                assert!(caps.unwrap().add.has(cap));
            });
        }

        fn assert_capability_sub_size(&self, expected: usize) {
            self.with_task_capabilities(|caps| {
                assert_eq!(caps.unwrap().sub.size(), expected);
            });
        }

        fn assert_capability_add_size(&self, expected: usize) {
            self.with_task_capabilities(|caps| {
                assert_eq!(caps.unwrap().add.size(), expected);
            });
        }

        fn assert_capability_add_is_empty(&self) {
            self.with_task_capabilities(|caps| {
                assert!(caps.unwrap().add.is_empty());
            });
        }

        fn assert_setuid_is_none(&self) {
            let settings_ref = self.task();
            let task_ref = settings_ref.as_ref().borrow();
            assert!(task_ref.cred.setuid.is_none());
        }

        fn assert_setgid_is_none(&self) {
            let settings_ref = self.task();
            let task_ref = settings_ref.as_ref().borrow();
            assert!(task_ref.cred.setgid.is_none());
        }

        fn assert_capability_default_behavior(&self, expected: SetBehavior) {
            self.with_task_capabilities(|caps| {
                assert_eq!(caps.unwrap().default_behavior, expected);
            });
        }

        fn assert_capability_sub_has(&self, cap: Cap) {
            self.with_task_capabilities(|caps| {
                assert!(caps.unwrap().sub.has(cap));
            });
        }

        fn assert_capability_add_not_has(&self, cap: Cap) {
            self.with_task_capabilities(|caps| {
                assert!(!caps.unwrap().add.has(cap));
            });
        }

        fn assert_capability_sub_not_has(&self, cap: Cap) {
            self.with_task_capabilities(|caps| {
                assert!(!caps.unwrap().sub.has(cap));
            });
        }

        fn with_path_options<F, R>(&self, f: F) -> R
        where
            F: FnOnce(&SPathOptions) -> R,
        {
            let settings_ref = self.opt(Level::Task);
            let task_ref = settings_ref.as_ref().borrow();
            f(task_ref.path.as_ref().unwrap())
        }

        fn assert_path_default_behavior(&self, expected: PathBehavior) {
            self.with_path_options(|path_options| {
                assert_eq!(path_options.default_behavior, expected);
            });
        }

        fn assert_path_whitelist_contains(&self, path: &str) {
            self.with_path_options(|path_options| {
                let default = IndexSet::new();
                assert!(
                    path_options
                        .add
                        .as_ref()
                        .unwrap_or(&default)
                        .contains(&path.to_string())
                );
            });
        }

        fn assert_path_whitelist_not_contains(&self, path: &str) {
            self.with_path_options(|path_options| {
                let default = IndexSet::new();
                assert!(
                    !path_options
                        .add
                        .as_ref()
                        .unwrap_or(&default)
                        .contains(&path.to_string())
                );
            });
        }

        fn assert_path_blacklist_contains(&self, path: &str) {
            self.with_path_options(|path_options| {
                let default = IndexSet::new();
                assert!(
                    path_options
                        .sub
                        .as_ref()
                        .unwrap_or(&default)
                        .contains(&path.to_string())
                );
            });
        }

        fn assert_path_blacklist_not_contains(&self, path: &str) {
            self.with_path_options(|path_options| {
                let default = IndexSet::new();
                assert!(
                    !path_options
                        .sub
                        .as_ref()
                        .unwrap_or(&default)
                        .contains(&path.to_string())
                );
            });
        }

        fn assert_path_whitelist_is_empty(&self) {
            self.assert_path_whitelist_len(0);
        }

        fn assert_path_whitelist_len(&self, expected: usize) {
            self.with_path_options(|path_options| {
                let default = IndexSet::new();
                assert_eq!(
                    path_options.add.as_ref().unwrap_or(&default).len(),
                    expected
                );
            });
        }

        fn assert_path_blacklist_len(&self, expected: usize) {
            self.with_path_options(|path_options| {
                let default = IndexSet::new();
                assert_eq!(
                    path_options.sub.as_ref().unwrap_or(&default).len(),
                    expected
                );
            });
        }

        fn with_workdir_set<F, R>(&self, f: F) -> R
        where
            F: FnOnce(&SWorkdirSet) -> R,
        {
            let settings_ref = self.opt(Level::Task);
            let task_ref = settings_ref.as_ref().borrow();
            let workdir = task_ref.workdir.as_ref().expect("workdir expected");
            match workdir {
                SWorkdirEither::Struct(workdir_set) => f(workdir_set),
                SWorkdirEither::Path(_) => panic!("workdir set expected"),
            }
        }

        fn assert_workdir_is_path(&self, expected: &str) {
            let settings_ref = self.opt(Level::Task);
            let task_ref = settings_ref.as_ref().borrow();
            let workdir = task_ref.workdir.as_ref().expect("workdir expected");
            match workdir {
                SWorkdirEither::Path(path) => assert_eq!(path, expected),
                SWorkdirEither::Struct(workdir_set) => {
                    assert_eq!(workdir_set.fallback.as_deref(), Some(expected));
                }
            }
        }

        fn assert_workdir_default_behavior(&self, expected: WorkdirBehavior) {
            self.with_workdir_set(|workdir_set| {
                assert_eq!(workdir_set.default_behavior, expected);
            });
        }

        fn assert_workdir_whitelist_contains(&self, path: &str) {
            self.with_workdir_set(|workdir_set| {
                let default = IndexSet::new();
                assert!(
                    workdir_set
                        .add
                        .as_ref()
                        .unwrap_or(&default)
                        .contains(&path.to_string())
                );
            });
        }

        fn assert_workdir_whitelist_not_contains(&self, path: &str) {
            self.with_workdir_set(|workdir_set| {
                let default = IndexSet::new();
                assert!(
                    !workdir_set
                        .add
                        .as_ref()
                        .unwrap_or(&default)
                        .contains(&path.to_string())
                );
            });
        }

        fn assert_workdir_blacklist_contains(&self, path: &str) {
            self.with_workdir_set(|workdir_set| {
                let default = IndexSet::new();
                assert!(
                    workdir_set
                        .sub
                        .as_ref()
                        .unwrap_or(&default)
                        .contains(&path.to_string())
                );
            });
        }

        fn assert_workdir_blacklist_not_contains(&self, path: &str) {
            self.with_workdir_set(|workdir_set| {
                let default = IndexSet::new();
                assert!(
                    !workdir_set
                        .sub
                        .as_ref()
                        .unwrap_or(&default)
                        .contains(&path.to_string())
                );
            });
        }

        fn assert_workdir_whitelist_is_empty(&self) {
            self.assert_workdir_whitelist_len(0);
        }

        fn assert_workdir_whitelist_len(&self, expected: usize) {
            self.with_workdir_set(|workdir_set| {
                let default = IndexSet::new();
                assert_eq!(workdir_set.add.as_ref().unwrap_or(&default).len(), expected);
            });
        }

        fn assert_workdir_blacklist_len(&self, expected: usize) {
            self.with_workdir_set(|workdir_set| {
                let default = IndexSet::new();
                assert_eq!(workdir_set.sub.as_ref().unwrap_or(&default).len(), expected);
            });
        }

        fn with_env_options<F, R>(&self, f: F) -> R
        where
            F: FnOnce(&SEnvOptions) -> R,
        {
            let settings_ref = self.opt(Level::Task);
            let task_ref = settings_ref.as_ref().borrow();
            f(task_ref.env.as_ref().unwrap())
        }

        fn assert_env_default_behavior_is_delete(&self) {
            self.with_env_options(|env_options| {
                assert!(env_options.default_behavior.is_delete());
            });
        }

        fn assert_env_default_behavior_is_keep(&self) {
            self.with_env_options(|env_options| {
                assert!(env_options.default_behavior.is_keep());
            });
        }

        fn assert_env_default_behavior(&self, expected: EnvBehavior) {
            self.with_env_options(|env_options| {
                assert_eq!(env_options.default_behavior, expected);
            });
        }

        fn assert_env_keep_contains(&self, var: &str) {
            self.with_env_options(|env_options| {
                assert!(
                    env_options
                        .keep
                        .as_ref()
                        .unwrap()
                        .contains::<EnvKey>(&var.to_string().into())
                );
            });
        }

        fn assert_env_keep_len(&self, expected: usize) {
            self.with_env_options(|env_options| {
                assert_eq!(env_options.keep.as_ref().unwrap().len(), expected);
            });
        }

        fn assert_env_delete_contains(&self, var: &str) {
            self.with_env_options(|env_options| {
                assert!(
                    env_options
                        .delete
                        .as_ref()
                        .unwrap()
                        .contains::<EnvKey>(&var.to_string().into())
                );
            });
        }

        fn assert_env_delete_len(&self, expected: usize) {
            self.with_env_options(|env_options| {
                assert_eq!(env_options.delete.as_ref().unwrap().len(), expected);
            });
        }

        fn assert_env_set_key_value(&self, key: &str, value: &str) {
            self.with_env_options(|env_options| {
                assert_eq!(
                    env_options
                        .set
                        .as_ref()
                        .unwrap()
                        .get_key_value(key)
                        .unwrap(),
                    (&key.to_string(), &value.to_string())
                );
            });
        }

        fn assert_env_set_len(&self, expected: usize) {
            self.with_env_options(|env_options| {
                assert_eq!(env_options.set.as_ref().unwrap().len(), expected);
            });
        }

        fn assert_env_set_is_none(&self) {
            self.with_env_options(|env_options| {
                assert!(env_options.set.is_none());
            });
        }

        fn assert_env_set_key_not_exists(&self, key: &str) {
            self.with_env_options(|env_options| {
                assert!(
                    env_options
                        .set
                        .as_ref()
                        .unwrap()
                        .get_key_value(key)
                        .is_none()
                );
            });
        }

        fn assert_env_keep_not_contains(&self, var: &str) {
            self.with_env_options(|env_options| {
                assert!(
                    !env_options
                        .keep
                        .as_ref()
                        .unwrap()
                        .contains::<EnvKey>(&var.to_string().into())
                );
            });
        }

        fn assert_env_keep_is_none(&self) {
            self.with_env_options(|env_options| {
                assert!(env_options.keep.is_none());
            });
        }

        fn assert_env_delete_not_contains(&self, var: &str) {
            self.with_env_options(|env_options| {
                assert!(
                    !env_options
                        .delete
                        .as_ref()
                        .unwrap()
                        .contains::<EnvKey>(&var.to_string().into())
                );
            });
        }

        fn assert_env_delete_is_none(&self) {
            self.with_env_options(|env_options| {
                assert!(env_options.delete.is_none());
            });
        }

        fn assert_env_check_contains(&self, var: &str) {
            self.with_env_options(|env_options| {
                assert!(
                    env_options
                        .check
                        .as_ref()
                        .unwrap()
                        .contains::<EnvKey>(&var.to_string().into())
                );
            });
        }

        fn assert_env_check_not_contains(&self, var: &str) {
            self.with_env_options(|env_options| {
                assert!(
                    !env_options
                        .check
                        .as_ref()
                        .unwrap()
                        .contains::<EnvKey>(&var.to_string().into())
                );
            });
        }

        fn assert_env_check_len(&self, expected: usize) {
            self.with_env_options(|env_options| {
                assert_eq!(env_options.check.as_ref().unwrap().len(), expected);
            });
        }

        fn assert_env_check_is_none(&self) {
            self.with_env_options(|env_options| {
                assert!(env_options.check.is_none());
            });
        }

        // Root option helpers
        fn assert_root_option(&self, expected: Option<&SPrivileged>) {
            let settings_ref = self.opt(Level::Task);
            let task_ref = settings_ref.as_ref().borrow();
            assert_eq!(task_ref.root.as_ref(), expected);
        }

        // Bounding option helpers
        fn assert_bounding_option(&self, expected: Option<&SBounding>) {
            let settings_ref = self.opt(Level::Task);
            let task_ref = settings_ref.as_ref().borrow();
            assert_eq!(task_ref.bounding.as_ref(), expected);
        }

        // Authentication option helpers
        fn assert_authentication_option(&self, expected: Option<&SAuthentication>) {
            let settings_ref = self.opt(Level::Task);
            let task_ref = settings_ref.as_ref().borrow();
            assert_eq!(task_ref.authentication.as_ref(), expected);
        }

        // Execinfo option helpers
        fn assert_execinfo_option(&self, expected: Option<&SInfo>) {
            let settings_ref = self.opt(Level::Task);
            let task_ref = settings_ref.as_ref().borrow();
            assert_eq!(task_ref.execinfo.as_ref(), expected);
        }

        // SUMask option helpers
        fn assert_umask_option(&self, expected: Option<&SUMask>) {
            let settings_ref = self.opt(Level::Task);
            let task_ref = settings_ref.as_ref().borrow();
            assert_eq!(task_ref.umask.as_ref(), expected);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn setup(name: &str) -> Defer<impl FnOnce()> {
        let file_path = format!("{RAR_CFG_PATH}.{name}");
        println!("Setting up test with file path: {file_path}");
        let mut versionned = FileSettings::builder()
            .root(
                file_path.clone().into(),
                RootSettings::builder()
                    .storage(
                        SettingsContent::builder()
                            .method(StorageMethod::JSON)
                            .settings(
                                RemoteStorageSettings::builder()
                                    .path(file_path.clone())
                                    .not_immutable()
                                    .build(),
                            )
                            .build(),
                    )
                    .config(
                        SPolicy::builder()
                            .options(|opt| {
                                opt.timeout(
                                    STimeout::builder()
                                        .type_field(TimestampType::PPID)
                                        .duration(
                                            SignedDuration::from_hours(15)
                                                .checked_add(SignedDuration::from_mins(30))
                                                .unwrap()
                                                .checked_add(SignedDuration::from_secs(30))
                                                .unwrap(),
                                        )
                                        .max_usage(1)
                                        .build(),
                                )
                                .path(
                                    SPathOptions::builder(PathBehavior::Delete)
                                        .add(["path1", "path2"])
                                        .sub(["path3", "path4"])
                                        .build(),
                                )
                                .env(
                                    SEnvOptions::builder(EnvBehavior::Delete)
                                        .keep(["env1", "env2"])
                                        .unwrap()
                                        .check(["env3", "env4"])
                                        .unwrap()
                                        .delete(["env5", "env6"])
                                        .unwrap()
                                        .set([("env7", "val7"), ("env8", "val8")])
                                        .build(),
                                )
                                .root(SPrivileged::Privileged)
                                .bounding(SBounding::Ignore)
                                .build()
                            })
                            .role(
                                SRole::builder("complete")
                                    .options(|opt| {
                                        opt.timeout(
                                            STimeout::builder()
                                                .type_field(TimestampType::PPID)
                                                .duration(
                                                    SignedDuration::from_hours(15)
                                                        .checked_add(SignedDuration::from_mins(30))
                                                        .unwrap()
                                                        .checked_add(SignedDuration::from_secs(30))
                                                        .unwrap(),
                                                )
                                                .max_usage(1)
                                                .build(),
                                        )
                                        .path(
                                            SPathOptions::builder(PathBehavior::Delete)
                                                .add(["path1", "path2"])
                                                .sub(["path3", "path4"])
                                                .build(),
                                        )
                                        .env(
                                            SEnvOptions::builder(EnvBehavior::Delete)
                                                .keep(["env1", "env2"])
                                                .unwrap()
                                                .check(["env3", "env4"])
                                                .unwrap()
                                                .delete(["env5", "env6"])
                                                .unwrap()
                                                .set([("env7", "val7"), ("env8", "val8")])
                                                .build(),
                                        )
                                        .root(SPrivileged::Privileged)
                                        .bounding(SBounding::Ignore)
                                        .build()
                                    })
                                    .actor(SActor::user(0).build())
                                    .actor(SActor::group(0).build())
                                    .actor(SActor::group(["groupA", "groupB"]).build())
                                    .task(
                                        STask::builder("t_complete")
                                            .options(|opt| {
                                                opt.timeout(
                                                    STimeout::builder()
                                                        .type_field(TimestampType::PPID)
                                                        .duration(
                                                            SignedDuration::from_hours(15)
                                                                .checked_add(
                                                                    SignedDuration::from_mins(30),
                                                                )
                                                                .unwrap()
                                                                .checked_add(
                                                                    SignedDuration::from_secs(30),
                                                                )
                                                                .unwrap(),
                                                        )
                                                        .max_usage(1)
                                                        .build(),
                                                )
                                                .path(
                                                    SPathOptions::builder(PathBehavior::Delete)
                                                        .add(["path1", "path2"])
                                                        .sub(["path3", "path4"])
                                                        .build(),
                                                )
                                                .env(
                                                    SEnvOptions::builder(EnvBehavior::Delete)
                                                        .keep(["env1", "env2"])
                                                        .unwrap()
                                                        .check(["env3", "env4"])
                                                        .unwrap()
                                                        .delete(["env5", "env6"])
                                                        .unwrap()
                                                        .set([("env7", "val7"), ("env8", "val8")])
                                                        .build(),
                                                )
                                                .root(SPrivileged::Privileged)
                                                .bounding(SBounding::Ignore)
                                                .build()
                                            })
                                            .commands(
                                                SCommands::builder(SetBehavior::All)
                                                    .add(["ls".into(), "echo".into()])
                                                    .sub(["cat".into(), "grep".into()])
                                                    .build(),
                                            )
                                            .cred(
                                                SCredentials::builder()
                                                    .setuid("user1")
                                                    .setgid(SGroupsEither::MandatoryGroups(
                                                        SGroups::from(["setgid1", "setgid2"]),
                                                    ))
                                                    .capabilities(
                                                        SCapabilities::builder(SetBehavior::All)
                                                            .add_cap(Cap::LINUX_IMMUTABLE)
                                                            .add_cap(Cap::NET_BIND_SERVICE)
                                                            .sub_cap(Cap::SYS_ADMIN)
                                                            .sub_cap(Cap::SYS_BOOT)
                                                            .build(),
                                                    )
                                                    .build(),
                                            )
                                            .build(),
                                    )
                                    .build(),
                            )
                            .build(),
                    )
                    .build(),
            )
            .unwrap()
            .build();
        versionned.save_all().unwrap();
        defer(move || {
            std::fs::remove_file(file_path).unwrap();
        })
    }

    // we need to test every commands
    // chsr r r1 create
    // chsr r r1 delete
    // chsr r r1 show (actors|tasks|all)
    // chsr r r1 purge (actors|tasks|all)
    // chsr r r1 grant -u user1 -g group1 group2&group3
    // chsr r r1 revoke -u user1 -g group1 group2&group3
    // chsr r r1 task t1 show (all|cmd|cred)
    // chsr r r1 task t1 purge (all|cmd|cred)
    // chsr r r1 t t1 add
    // chsr r r1 t t1 del
    // chsr r r1 t t1 commands show
    // chsr r r1 t t1 cmd setpolicy (deny-all|allow-all)
    // chsr r r1 t t1 cmd (whitelist|blacklist) (add|del) super command with spaces
    // chsr r r1 t t1 credentials show
    // chsr r r1 t t1 cred (unset|set) --caps capA,capB,capC --setuid user1 --setgid group1,group2
    // chsr r r1 t t1 cred caps setpolicy (deny-all|allow-all)
    // chsr r r1 t t1 cred caps (whitelist|blacklist) (add|del) capA capB capC
    // chsr (r r1) (t t1) options show (all|path|env|root|bounding)
    // chsr o path set /usr/bin:/bin this regroups setpolicy delete and whitelist set
    // chsr o path setpolicy (delete-all|keep-all|inherit)
    // chsr o path (whitelist|blacklist) (add|del|set|purge) /usr/bin:/bin

    // chsr o env set MYVAR=1 VAR2=2 //this regroups setpolicy delete and whitelist set
    // chsr o env setpolicy (delete-all|keep-all|inherit)
    // chsr o env (whitelist|blacklist|checklist) (add|del|set|purge) MYVAR=1

    // chsr o root (privileged|user|inherit)
    // chsr o bounding (strict|ignore|inherit)

    // chsr o timeout set --type tty --duration 5:00 --max_usage 1
    // chsr o t unset --type --duration --max_usage

    // chsr o workdir set /home/user
    // chsr o workdir setpolicy (all|none|inherit)
    // chsr o workdir (whitelist|blacklist) (add|del|set|purge) /home/user/**

    #[test]
    fn test_usage_without_policy() {
        // printed without the policy
        assert!(matches!(usage_without_policy(["--help"]), Some(Ok(false))));
        assert!(matches!(usage_without_policy(["-h"]), Some(Ok(false))));
        assert!(matches!(
            usage_without_policy(["not-a-command"]),
            Some(Err(_))
        ));
        // these need the policy
        assert!(usage_without_policy(["list"]).is_none());
        assert!(usage_without_policy(["role", "r", "add"]).is_none());
        assert!(usage_without_policy(["upgrade"]).is_none());
    }

    /// The policy as saved in the file of the test `name`, which must load again (parsed, not
    /// opened: the test still holds the lock of the file).
    fn saved_policy(ctx: &mut TestContext, name: &str) -> Value {
        ctx.settings.save_all().unwrap();
        let content = fs::read_to_string(format!("{RAR_CFG_PATH}.{name}")).unwrap();
        serde_json::from_str::<RootSettings>(&content).expect("the saved policy loads again");
        serde_json::from_str(&content).unwrap()
    }

    fn saved_role<'v>(saved: &'v Value, role: &str) -> &'v Value {
        saved["roles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == role)
            .unwrap()
    }

    fn saved_task<'v>(saved: &'v Value, role: &str, task: &str) -> &'v Value {
        saved_role(saved, role)["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == task)
            .unwrap()
    }

    #[test]
    fn test_new_options_hold_only_what_is_set() {
        let name = "new_options_hold_only_what_is_set";
        let (mut ctx, _defer) = TestContext::new(name);
        ctx.settings.get_root().config.as_ref().borrow_mut().options = None;
        ctx.assert_command_success("o bounding strict");
        ctx.assert_command_success("r fresh create");
        ctx.assert_command_success("r fresh o root user");
        ctx.assert_command_success("r fresh t t1 add");
        ctx.assert_command_success("r fresh t t1 o path whitelist add /opt/bin");
        let saved = saved_policy(&mut ctx, name);
        // the other options stay inherited, not written with the built-in defaults
        assert_eq!(saved["options"], serde_json::json!({"bounding": "strict"}));
        assert_eq!(
            saved_role(&saved, "fresh")["options"],
            serde_json::json!({"root": "user"})
        );
        assert_eq!(
            saved_task(&saved, "fresh", "t1")["options"],
            serde_json::json!({"path": {"add": ["/opt/bin"]}})
        );
    }

    #[test]
    fn test_list_edits_on_a_level_without_the_option() {
        let name = "list_edits_on_a_level_without_the_option";
        let (mut ctx, _defer) = TestContext::new(name);
        ctx.assert_command_success("r fresh create");
        ctx.assert_command_success("r fresh t t1 add");
        ctx.assert_command_success("r fresh t t1 o env whitelist add MYVAR");
        ctx.assert_command_success("r fresh t t1 o env checklist add TZ");
        ctx.assert_command_success("r fresh o path blacklist add /tmp");
        // removing from a list that the level does not define changes nothing
        ctx.assert_command_success("r fresh o env blacklist del LD_PRELOAD");
        ctx.assert_command_success("r fresh t t1 o path whitelist del /usr/bin");
        let saved = saved_policy(&mut ctx, name);
        assert_eq!(
            saved_task(&saved, "fresh", "t1")["options"],
            serde_json::json!({"env": {"keep": ["MYVAR"], "check": ["TZ"]}})
        );
        assert_eq!(
            saved_role(&saved, "fresh")["options"],
            serde_json::json!({"path": {"sub": ["/tmp"]}})
        );
    }

    #[test]
    fn test_options_timeout() {
        let name = "options_timeout";
        let (mut ctx, _defer) = TestContext::new(name);
        // set changes the fields given and keeps the others
        ctx.assert_command_success("o timeout set --type tty");
        ctx.assert_command_success("o timeout set -d 5:00");
        assert_eq!(
            saved_policy(&mut ctx, name)["options"]["timeout"],
            serde_json::json!({"type": "tty", "duration": "00:05:00", "max_usage": 1})
        );
        // unset removes the fields named, then the option once nothing is left
        ctx.assert_command_success("o timeout unset --max-usage");
        assert_eq!(
            saved_policy(&mut ctx, name)["options"]["timeout"],
            serde_json::json!({"type": "tty", "duration": "00:05:00"})
        );
        ctx.assert_command_success("o timeout unset --type --duration");
        assert!(
            saved_policy(&mut ctx, name)["options"]
                .get("timeout")
                .is_none()
        );
        // a field that this version does not know is kept
        ctx.opt(Level::Role)
            .as_ref()
            .borrow_mut()
            .timeout
            .as_mut()
            .unwrap()
            .extra_fields
            .insert("future".into(), Value::from(1));
        ctx.assert_command_success("r complete o timeout unset --type --duration --max-usage");
        ctx.assert_command_success("r complete o timeout set --max-usage 3");
        // a level without the option
        ctx.assert_command_success("r fresh create");
        ctx.assert_command_success("r fresh o timeout set --type uid");
        // refused, without a change
        for command in [
            "o timeout set --type",
            "o timeout set --duration",
            "o timeout set --max-usage",
        ] {
            assert!(ctx.run_command(command).is_err(), "{command}");
        }
        ctx.assert_command_no_change("r complete t t_complete o show timeout");
        let saved = saved_policy(&mut ctx, name);
        assert!(saved["options"].get("timeout").is_none());
        assert_eq!(
            saved_role(&saved, "complete")["options"]["timeout"],
            serde_json::json!({"max_usage": 3, "future": 1})
        );
        assert_eq!(
            saved_role(&saved, "fresh")["options"],
            serde_json::json!({"timeout": {"type": "uid"}})
        );
    }

    #[test]
    fn test_options_env_names() {
        let name = "options_env_names";
        let (mut ctx, _defer) = TestContext::new(name);
        // one letter and patterns, like the policy accepts
        ctx.assert_command_success("o env whitelist add A");
        ctx.assert_command_success("o env whitelist add LC_*,*_PROXY");
        ctx.assert_command_success("o env setlist add Z=1");
        // a name that the policy refuses is an error, not a panic
        for command in [
            "o env whitelist add MY-VAR",
            "o env whitelist add 1VAR",
            "o env setlist add BAD*=1",
        ] {
            assert!(ctx.run_command(command).is_err(), "{command}");
        }
        let saved = saved_policy(&mut ctx, name);
        assert_eq!(
            saved["options"]["env"]["keep"],
            serde_json::json!(["env1", "env2", "A", "LC_*", "*_PROXY"])
        );
        assert_eq!(saved["options"]["env"]["set"]["Z"], "1");
        assert!(saved["options"]["env"]["set"].get("BAD*").is_none());
    }

    #[test]
    fn test_options_show_every_option_at_every_level() {
        let (mut ctx, _defer) = TestContext::new("options_show_every_option_at_every_level");
        for level in ["", "r complete ", "r complete t t_complete "] {
            for option in [
                "",
                "all",
                "path",
                "env",
                "root",
                "bounding",
                "timeout",
                "password",
                "authentication",
                "auth",
                "execinfo",
                "info",
                "umask",
                "mask",
                "workdir",
            ] {
                ctx.assert_command_no_change(format!("{level}o show {option}").trim_end());
            }
            // not options: refused, never a panic
            for option in ["cmd", "cred"] {
                assert!(ctx.run_command(&format!("{level}o show {option}")).is_err());
            }
        }
    }

    #[test]
    fn test_missing_targets_are_errors() {
        let (mut ctx, _defer) = TestContext::new("missing_targets_are_errors");
        for command in [
            "r complete t nope purge",
            "r complete t nope show",
            "r nope t t1 purge",
            "r nope o root user",
            "r complete t nope o root user",
        ] {
            assert!(ctx.run_command(command).is_err(), "{command}");
        }
        // purges that the grammar accepts, whatever they do, never panic
        for command in [
            "r complete t t_complete cmd whitelist purge",
            "r complete t t_complete cred caps whitelist purge",
            "o workdir blacklist purge",
            "o env setlist purge",
        ] {
            let _ = ctx.run_command(command);
        }
    }

    /// The paths of the fields named `future` in `value`.
    fn future_fields(value: &Value, prefix: &str, out: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    let path = format!("{prefix}/{key}");
                    if key == "future" {
                        out.push(path.clone());
                    }
                    future_fields(value, &path, out);
                }
            }
            Value::Array(items) => {
                for (i, value) in items.iter().enumerate() {
                    future_fields(value, &format!("{prefix}[{i}]"), out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn test_unknown_fields_survive_a_save() {
        let path = format!("{RAR_CFG_PATH}.unknown_fields_survive_a_save");
        let _cleanup = defer(|| {
            let _ = fs::remove_file(format!("{RAR_CFG_PATH}.unknown_fields_survive_a_save"));
        });
        // the credential sets (setuid, setgid, capabilities) refuse unknown fields, as dosr does
        let policy = serde_json::json!({
            "version": rootasrole_core::PACKAGE_VERSION.to_string(),
            "future": 1,
            "storage": {"method": "json", "settings": {"path": path, "future": 1}, "future": 1},
            "options": {"future": 1,
                "path": {"default": "delete", "add": ["/usr/bin"], "future": 1},
                "env": {"default": "delete", "keep": ["A"], "future": 1},
                "timeout": {"type": "tty", "future": 1},
                "password": {"tries": 3, "future": 1},
                "workdir": {"default": "all", "fallback": "/", "future": 1}},
            "roles": [{"name": "r", "future": 1,
                "actors": [{"type": "user", "id": 0, "future": 1},
                    {"type": "group", "groups": ["root"], "future": 1}],
                "options": {"future": 1, "path": {"default": "keep-safe", "future": 1}},
                "tasks": [{"name": "t", "future": 1,
                    "cred": {"future": 1,
                        "setuid": {"default": "all", "fallback": "root"},
                        "setgid": {"default": "all", "fallback": ["root"]},
                        "capabilities": {"default": "none", "add": ["CAP_NET_RAW"]}},
                    "commands": {"default": "none", "add": ["/usr/bin/ls"], "future": 1},
                    "options": {"future": 1}}]}]
        });
        fs::write(&path, serde_json::to_string_pretty(&policy).unwrap()).unwrap();
        let mut settings =
            FileSettings::write_all(path.clone(), path.clone(), StorageMethod::JSON).unwrap();
        assert!(
            main(&mut settings, "o bounding strict".split(' '))
                .call()
                .unwrap()
        );
        settings.save_all().unwrap();
        drop(settings);
        let saved: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let (mut before, mut after) = (Vec::new(), Vec::new());
        future_fields(&policy, "", &mut before);
        future_fields(&saved, "", &mut after);
        assert_eq!(before.len(), 18);
        let lost: Vec<_> = before
            .iter()
            .filter(|field| !after.contains(field))
            .collect();
        assert!(lost.is_empty(), "lost: {lost:?}");
    }

    #[test]
    fn test_purge_returns_to_inheritance() {
        let name = "purge_returns_to_inheritance";
        let (mut ctx, _defer) = TestContext::new(name);
        ctx.assert_command_success("o workdir whitelist add /srv");
        ctx.assert_command_success("o workdir blacklist add /tmp");
        // the level no longer defines the list, the upper ones apply again
        for command in [
            "o path whitelist purge",
            "o path blacklist purge",
            "o workdir whitelist purge",
            "o env checklist purge",
            "o env blacklist purge",
        ] {
            ctx.assert_command_success(command);
        }
        let policy = saved_policy(&mut ctx, name);
        let options = &policy["options"];
        assert!(options["path"].get("add").is_none(), "{options}");
        assert!(options["path"].get("sub").is_none(), "{options}");
        assert!(options["workdir"].get("add").is_none(), "{options}");
        assert_eq!(options["workdir"]["sub"], serde_json::json!(["/tmp"]));
        assert!(options["env"].get("check").is_none(), "{options}");
        assert!(options["env"].get("delete").is_none(), "{options}");
        // on a level without the option, nothing changes
        ctx.assert_command_success("r fresh create");
        ctx.assert_command_success("r fresh o path blacklist purge");
        ctx.assert_command_success("r fresh o workdir whitelist purge");
        let policy = saved_policy(&mut ctx, name);
        assert!(saved_role(&policy, "fresh").get("options").is_none());
    }

    #[test]
    fn test_env_keep_only_keeps_the_other_fields() {
        let name = "env_keep_only_keeps_the_other_fields";
        let (mut ctx, _defer) = TestContext::new(name);
        ctx.assert_command_success("o env keep-only A,B");
        let env = saved_policy(&mut ctx, name)["options"]["env"].clone();
        assert_eq!(
            env,
            serde_json::json!({
                "default": "delete",
                "keep": ["A", "B"],
                "check": ["env3", "env4"],
                "delete": ["env5", "env6"],
                "set": {"env7": "val7", "env8": "val8"}
            })
        );
        ctx.assert_command_success("o env delete-only C");
        let env = saved_policy(&mut ctx, name)["options"]["env"].clone();
        assert_eq!(env["default"], "keep");
        assert_eq!(env["delete"], serde_json::json!(["C"]));
        assert_eq!(env["keep"], serde_json::json!(["A", "B"]));
        assert_eq!(env["check"], serde_json::json!(["env3", "env4"]));
    }

    // a uid or a gid typed on the command line is saved as a number: saved as a string, dosr
    // looked the user up by the name "1000", which nobody has
    #[test]
    fn test_ids_typed_in_chsr_are_saved_as_numbers() {
        let name = "ids_typed_in_chsr_are_saved_as_numbers";
        let (mut ctx, _defer) = TestContext::new(name);
        for command in [
            "r complete grant -u 1000 -g 1001 -g 1002&adm",
            "r complete t t_complete cred set --setuid 1003 --setgid 1004,adm",
        ] {
            ctx.assert_command_success(command);
        }
        let saved = saved_policy(&mut ctx, name);
        let actors = saved_role(&saved, "complete")["actors"]
            .as_array()
            .unwrap()
            .clone();
        for actor in [
            serde_json::json!({"type": "user", "id": 1000}),
            serde_json::json!({"type": "group", "groups": 1001}),
            serde_json::json!({"type": "group", "groups": [1002, "adm"]}),
        ] {
            assert!(actors.contains(&actor), "{actor} not in {actors:?}");
        }
        let task = saved_task(&saved, "complete", "t_complete");
        assert_eq!(task["cred"]["setuid"], 1003);
        assert_eq!(task["cred"]["setgid"], serde_json::json!([1004, "adm"]));
    }

    #[test]
    fn test_simple_edits_are_saved() {
        let name = "simple_edits_are_saved";
        let (mut ctx, _defer) = TestContext::new(name);
        for command in [
            "o root user",
            "o bounding strict",
            "o auth skip",
            "o info hide",
            "o umask 077",
            "r complete o root user",
            "r complete o umask 027",
            "r complete t t_complete o workdir set /srv",
            "r complete t t_complete o auth perform",
            "r complete grant -u alice -g staff&wheel",
            "r complete t t_complete cred set --setuid root --setgid root,adm",
            "r complete t t_complete cred caps whitelist add cap_net_raw",
            "r complete t t_complete cmd whitelist add /usr/bin/id -u",
            "r complete t t_complete cmd setpolicy deny-all",
            "r complete t t2 add",
        ] {
            ctx.assert_command_success(command);
        }
        let saved = saved_policy(&mut ctx, name);
        let global = &saved["options"];
        assert_eq!(global["root"], "user");
        assert_eq!(global["bounding"], "strict");
        assert_eq!(global["authentication"], "skip");
        assert_eq!(global["execinfo"], "hide");
        assert_eq!(global["umask"], "077");
        let role = saved_role(&saved, "complete");
        assert_eq!(role["options"]["root"], "user");
        assert_eq!(role["options"]["umask"], "027");
        let actors = role["actors"].as_array().unwrap();
        assert!(actors.contains(&serde_json::json!({"type": "user", "id": "alice"})));
        assert!(
            actors.contains(&serde_json::json!({"type": "group", "groups": ["staff", "wheel"]}))
        );
        let task = saved_task(&saved, "complete", "t_complete");
        assert_eq!(task["options"]["workdir"], "/srv");
        assert_eq!(task["options"]["authentication"], "perform");
        assert_eq!(task["cred"]["setuid"], "root");
        assert_eq!(task["cred"]["setgid"], serde_json::json!(["root", "adm"]));
        assert!(
            task["cred"]["capabilities"]["add"]
                .as_array()
                .unwrap()
                .contains(&Value::from("NET_RAW"))
        );
        assert_eq!(task["commands"]["default"], "none");
        assert!(
            task["commands"]["add"]
                .as_array()
                .unwrap()
                .contains(&Value::from("/usr/bin/id -u"))
        );
        assert_eq!(saved_task(&saved, "complete", "t2")["name"], "t2");
        // deletions
        for command in ["o root del", "o umask del", "r complete t t2 del"] {
            ctx.assert_command_success(command);
        }
        let saved = saved_policy(&mut ctx, name);
        assert!(saved["options"].get("root").is_none());
        assert!(saved["options"].get("umask").is_none());
        assert!(
            saved_role(&saved, "complete")["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|task| task["name"] != "t2")
        );
    }

    #[test]
    fn test_cred_setuid_and_setgid_forms() {
        let name = "cred_setuid_and_setgid_forms";
        let (mut ctx, _defer) = TestContext::new(name);
        for (command, setuid, setgid) in [
            (
                "r complete t t_complete cred set -u root -g adm",
                "root",
                serde_json::json!("adm"),
            ),
            (
                "r complete t t_complete cred set --setuid=nobody --setgid=root&adm",
                "nobody",
                serde_json::json!(["root", "adm"]),
            ),
            (
                "r complete t t_complete cred set --setuid daemon --setgid root,adm,staff",
                "daemon",
                serde_json::json!(["root", "adm", "staff"]),
            ),
        ] {
            ctx.assert_command_success(command);
            let saved = saved_policy(&mut ctx, name);
            let cred = &saved_task(&saved, "complete", "t_complete")["cred"];
            assert_eq!(cred["setuid"], setuid, "{command}");
            assert_eq!(cred["setgid"], setgid, "{command}");
        }
    }

    #[test]
    fn test_umask_is_octal() {
        let (mut ctx, _defer) = TestContext::new("umask_is_octal");
        for command in ["o umask 999", "o umask 1000", "o umask 7777"] {
            assert!(ctx.run_command(command).is_err(), "{command}");
        }
        assert!(ctx.opt(Level::Global).as_ref().borrow().umask.is_none());
    }

    /// A root file pointing to a policy directory holding `files`, as the Debian package and
    /// `cargo xtask install` lay them out. Returns the root file and the directory.
    fn policy_directory(
        name: &str,
        files: &[(&str, Value)],
    ) -> (String, String, impl Drop + use<>) {
        let root = format!("{RAR_CFG_PATH}.{name}");
        let dir = format!("{RAR_CFG_PATH}.{name}.d");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let version = rootasrole_core::PACKAGE_VERSION.to_string();
        fs::write(
            &root,
            serde_json::to_string_pretty(&serde_json::json!({
                "version": version,
                "storage": {"method": "json", "settings": {"path": dir, "immutable": false}}
            }))
            .unwrap(),
        )
        .unwrap();
        for (file, policy) in files {
            let mut policy = policy.clone();
            policy["version"] = Value::from(version.clone());
            fs::write(
                format!("{dir}/{file}"),
                serde_json::to_string_pretty(&policy).unwrap(),
            )
            .unwrap();
        }
        let (root_cleanup, dir_cleanup) = (root.clone(), dir.clone());
        let cleanup = defer(move || {
            let _ = fs::remove_file(&root_cleanup);
            let _ = fs::remove_dir_all(&dir_cleanup);
        });
        (root, dir, cleanup)
    }

    /// Run `command` with chsr on the policy of `root`, and save it like chsr does.
    fn chsr_on(root: &str, command: &str) -> Result<bool, Box<dyn Error>> {
        let mut settings =
            FileSettings::write_all(root.to_string(), root.to_string(), StorageMethod::JSON)?;
        let changed = main(&mut settings, command.split(' ')).call()?;
        if changed {
            settings.save_all()?;
        }
        Ok(changed)
    }

    fn role_names(path: &str) -> Vec<String> {
        let policy: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        policy["roles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|role| role["name"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn test_policy_directory_targets_one_file() {
        let (root, dir, _cleanup) = policy_directory(
            "policy_directory_targets_one_file",
            &[
                ("default.json", serde_json::json!({"roles": []})),
                (
                    "extra.json",
                    serde_json::json!({"roles": [{"name": "x", "actors": [{"user": "root"}]}]}),
                ),
            ],
        );
        let (default, extra) = (format!("{dir}/default.json"), format!("{dir}/extra.json"));
        let root_before = fs::read_to_string(&root).unwrap();
        let extra_before = fs::read_to_string(&extra).unwrap();
        // without a file named, the role goes to default.json, the files that did not change
        // are not written again (extra.json keeps its short form)
        assert!(chsr_on(&root, "r newrole create").unwrap());
        assert_eq!(role_names(&default), ["newrole"]);
        assert_eq!(fs::read_to_string(&root).unwrap(), root_before);
        assert_eq!(fs::read_to_string(&extra).unwrap(), extra_before);
        // a file named by its name in the directory, or by its path
        let default_before = fs::read_to_string(&default).unwrap();
        assert!(chsr_on(&root, "file extra.json r other create").unwrap());
        assert!(chsr_on(&root, &format!("file {extra} r another create")).unwrap());
        assert_eq!(role_names(&extra), ["x", "other", "another"]);
        assert_eq!(fs::read_to_string(&default).unwrap(), default_before);
        assert!(chsr_on(&root, "file extra.json r x grant -u daemon").unwrap());
        // a file that is not one of the policy
        assert!(chsr_on(&root, "file nope.json r y create").is_err());
        assert!(chsr_on(&root, "file /etc/passwd r y create").is_err());
        // listings change nothing
        assert!(!chsr_on(&root, "list").unwrap());
        assert!(!chsr_on(&root, "file list").unwrap());
        assert!(!chsr_on(&root, "file extra.json list").unwrap());
        assert_eq!(fs::read_to_string(&default).unwrap(), default_before);
    }

    /// The names of the roles of the CBOR policy file `path`; the file is closed, and unlocked,
    /// before this returns.
    fn cbor_role_names(path: &str) -> Vec<String> {
        let policy = FileSettings::read_policy(path, StorageMethod::CBOR).unwrap();
        policy
            .data
            .data
            .borrow()
            .roles
            .iter()
            .map(|role| role.as_ref().borrow().name.clone())
            .collect()
    }

    /// The names of the roles of the root file `path`, the policy inside it.
    fn root_role_names(path: &str) -> Vec<String> {
        let root: Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        root["roles"]
            .as_array()
            .map(|roles| {
                roles
                    .iter()
                    .map(|role| role["name"].as_str().unwrap().to_string())
                    .collect()
            })
            .unwrap_or_default()
    }

    // convert -r writes the policy where the root file then says, in the format asked, and the
    // root file stays where dosr reads it; -r back to the root file puts the policy inside it
    #[test]
    fn test_convert_reconfigure_moves_the_policy_not_the_root_file() {
        let name = "convert_reconfigure_moves_the_policy";
        let (ctx, _defer) = TestContext::new(name);
        let root = format!("{RAR_CFG_PATH}.{name}");
        let data = format!("{RAR_CFG_PATH}.{name}.bin");
        let _data_cleanup = defer(|| {
            let _ = fs::remove_file(format!("{RAR_CFG_PATH}.{name}.bin"));
        });
        // the settings of the context are closed: chsr_on opens the policy like chsr does
        drop(ctx);
        let roles = root_role_names(&root);
        assert!(!roles.is_empty());
        assert!(chsr_on(&root, &format!("convert -r cbor {data}")).unwrap());
        let saved: Value = serde_json::from_str(&fs::read_to_string(&root).unwrap()).unwrap();
        assert_eq!(saved["storage"]["method"], "cbor");
        assert_eq!(saved["storage"]["settings"]["path"], data.as_str());
        assert!(saved.get("roles").is_none(), "{saved}");
        let bytes = fs::read(&data).unwrap();
        assert!(
            serde_json::from_slice::<Value>(&bytes).is_err(),
            "written in CBOR"
        );
        assert_eq!(cbor_role_names(&data), roles);
        // an edit lands in the converted file, without waiting for its own lock
        assert!(chsr_on(&root, "r newrole create").unwrap());
        assert!(cbor_role_names(&data).contains(&"newrole".to_string()));
        // back into the root file, in the format of the root file
        assert!(chsr_on(&root, &format!("convert -r json {root}")).unwrap());
        let saved: Value = serde_json::from_str(&fs::read_to_string(&root).unwrap()).unwrap();
        assert_eq!(saved["storage"]["method"], "json");
        assert_eq!(saved["storage"]["settings"]["path"], root.as_str());
        let mut expected = roles;
        expected.push("newrole".to_string());
        assert_eq!(root_role_names(&root), expected);
        // a file of the current policy is not overwritten
        assert!(chsr_on(&root, &format!("convert -r cbor {data}")).unwrap());
        assert!(!chsr_on(&root, &format!("convert cbor {data}")).unwrap());
    }

    // a policy directory is converted one file at a time, never into an empty policy
    #[test]
    fn test_convert_a_policy_directory() {
        let (root, dir, _cleanup) = policy_directory(
            "convert_a_policy_directory",
            &[(
                "default.json",
                serde_json::json!({"roles": [{"name": "a", "actors": []}]}),
            )],
        );
        let out = format!("{dir}.out.json");
        let _out_cleanup = defer(|| {
            let _ = fs::remove_file(format!(
                "{RAR_CFG_PATH}.convert_a_policy_directory.d.out.json"
            ));
        });
        let root_before = fs::read_to_string(&root).unwrap();
        assert!(chsr_on(&root, &format!("convert json {out}")).is_err());
        assert!(chsr_on(&root, &format!("convert -r json {out}")).is_err());
        assert!(fs::metadata(&out).is_err());
        assert!(
            chsr_on(
                &root,
                &format!("convert --from json {dir}/default.json json {out}")
            )
            .unwrap()
        );
        assert_eq!(role_names(&out), ["a"]);
        assert_eq!(fs::read_to_string(&root).unwrap(), root_before);
    }

    #[test]
    fn test_a_file_that_cannot_be_loaded_says_why() {
        let (root, dir, _cleanup) = policy_directory(
            "a_file_that_cannot_be_loaded_says_why",
            &[("default.json", serde_json::json!({"roles": []}))],
        );
        // written by hand without its version: dosr reads it, chsr does not edit it
        fs::write(format!("{dir}/broken.json"), r#"{"roles": []}"#).unwrap();
        for name in ["broken.json".to_string(), format!("{dir}/broken.json")] {
            let error = chsr_on(&root, &format!("file {name} r y create"))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("cannot be loaded") && error.contains("version"),
                "{error}"
            );
        }
        let error = chsr_on(&root, "file nope.json r y create")
            .unwrap_err()
            .to_string();
        assert!(error.contains("is not a file of the policy"), "{error}");
    }

    #[test]
    fn test_editor_edits_the_file_of_the_other_commands() {
        let (root, dir, _cleanup) = policy_directory(
            "editor_edits_the_file_of_the_other_commands",
            &[
                ("default.json", serde_json::json!({"roles": []})),
                ("extra.json", serde_json::json!({"roles": []})),
            ],
        );
        let settings =
            FileSettings::write_all(root.clone(), root.clone(), StorageMethod::JSON).unwrap();
        let file = |name: &str| {
            Rc::clone(
                settings
                    .get(std::path::Path::new(&format!("{dir}/{name}")))
                    .unwrap(),
            )
        };
        let edits = |path: Option<&str>, expected: &Rc<RefCell<SPolicy>>| match editor_target(
            &settings,
            path.map(std::path::Path::new),
        )
        .unwrap()
        {
            EditorTarget::Policy(policy) => assert!(Rc::ptr_eq(&policy, expected), "{path:?}"),
            EditorTarget::Root => panic!("{path:?} opened the root file"),
        };
        // without a path, default.json of the directory, like chsr r newrole create
        edits(None, &file("default.json"));
        // another file, by its name or by its path
        edits(Some("extra.json"), &file("extra.json"));
        edits(Some(&format!("{dir}/extra.json")), &file("extra.json"));
        // the root file, by its path
        assert!(matches!(
            editor_target(&settings, Some(std::path::Path::new(&root))).unwrap(),
            EditorTarget::Root
        ));
        // a file that is not one of the policy is refused, instead of edited and never saved
        assert!(editor_target(&settings, Some(std::path::Path::new("nope.json"))).is_err());
        assert!(editor_target(&settings, Some(std::path::Path::new("/etc/passwd"))).is_err());
    }

    #[test]
    fn test_policy_directory_without_default_file() {
        let (root, dir, _cleanup) = policy_directory(
            "policy_directory_without_default_file",
            &[
                ("a.json", serde_json::json!({"roles": []})),
                ("b.json", serde_json::json!({"roles": []})),
            ],
        );
        // which file a role belongs to is not guessed
        let error = chsr_on(&root, "r y create").unwrap_err().to_string();
        assert!(error.contains("chsr file"), "{error}");
        assert!(chsr_on(&root, "file b.json r y create").unwrap());
        assert_eq!(role_names(&format!("{dir}/b.json")), ["y"]);
        assert!(role_names(&format!("{dir}/a.json")).is_empty());
    }

    #[test]
    fn test_role_links() {
        let name = "role_links";
        let (mut ctx, _defer) = TestContext::new(name);
        ctx.assert_command_success("r auditor create");
        ctx.assert_command_success("r junior create");
        ctx.assert_command_success("r complete ssd add auditor");
        ctx.assert_command_success("r complete ssd add auditor,other");
        ctx.assert_command_success("r complete parents set junior");
        let saved = saved_policy(&mut ctx, name);
        let role = saved_role(&saved, "complete");
        assert_eq!(role["ssd"], serde_json::json!(["auditor", "other"]));
        assert_eq!(role["parents"], serde_json::json!(["junior"]));
        // del and purge change the links, never the role (del also deletes a role)
        ctx.assert_command_success("r complete ssd del other");
        ctx.assert_command_success("r complete parents purge");
        let saved = saved_policy(&mut ctx, name);
        let role = saved_role(&saved, "complete");
        assert_eq!(role["ssd"], serde_json::json!(["auditor"]));
        assert!(role.get("parents").is_none());
        // a role cannot exclude itself or be its own parent
        assert!(ctx.run_command("r complete ssd add complete").is_err());
        assert!(
            ctx.run_command("r complete parents add junior,complete")
                .is_err()
        );
        assert!(ctx.run_command("r nope ssd add auditor").is_err());
    }

    #[test]
    fn test_task_purpose() {
        let name = "task_purpose";
        let (mut ctx, _defer) = TestContext::new(name);
        ctx.assert_command_success("r complete t t_complete purpose set Back up the \"databases\"");
        let saved = saved_policy(&mut ctx, name);
        assert_eq!(
            saved_task(&saved, "complete", "t_complete")["purpose"],
            "Back up the databases"
        );
        // unset removes the purpose, never the task (unset also deletes a task)
        ctx.assert_command_success("r complete t t_complete purpose unset");
        let saved = saved_policy(&mut ctx, name);
        assert!(
            saved_task(&saved, "complete", "t_complete")
                .get("purpose")
                .is_none()
        );
        assert!(ctx.run_command("r complete t nope purpose set x").is_err());
    }

    #[test]
    fn test_options_env_override() {
        let name = "options_env_override";
        let (mut ctx, _defer) = TestContext::new(name);
        ctx.assert_command_success("o env override allow");
        ctx.assert_command_success("r complete t t_complete o env override deny");
        ctx.assert_command_success("r fresh create");
        ctx.assert_command_success("r fresh o env override allow");
        let saved = saved_policy(&mut ctx, name);
        assert_eq!(saved["options"]["env"]["override_behavior"], true);
        assert_eq!(
            saved_task(&saved, "complete", "t_complete")["options"]["env"]["override_behavior"],
            false
        );
        assert_eq!(
            saved_role(&saved, "fresh")["options"],
            serde_json::json!({"env": {"override_behavior": true}})
        );
        ctx.assert_command_success("o env override unset");
        assert!(
            saved_policy(&mut ctx, name)["options"]["env"]
                .get("override_behavior")
                .is_none()
        );
    }

    #[test]
    fn test_commands_with_checks() {
        let name = "commands_with_checks";
        let (mut ctx, _defer) = TestContext::new(name);
        let hash = "a".repeat(64);
        ctx.assert_command_success(&format!(
            "r complete t t_complete cmd whitelist add --sha256 {hash} --read-only /usr/bin/id -u"
        ));
        ctx.assert_command_success(
            "r complete t t_complete cmd blacklist add --immutable /usr/bin/rm",
        );
        let saved = saved_policy(&mut ctx, name);
        let commands = &saved_task(&saved, "complete", "t_complete")["commands"];
        assert!(commands["add"].as_array().unwrap().contains(
            &serde_json::json!({"command": "/usr/bin/id -u", "sha256": hash, "read_only": true})
        ));
        assert!(
            commands["del"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!({"command": "/usr/bin/rm", "immutable": true}))
        );
        // the same command line in either form is the same command
        assert!(
            ctx.run_command("r complete t t_complete cmd whitelist add /usr/bin/id -u")
                .is_err()
        );
        ctx.assert_command_success("r complete t t_complete cmd whitelist del /usr/bin/id -u");
        let saved = saved_policy(&mut ctx, name);
        let add = &saved_task(&saved, "complete", "t_complete")["commands"]["add"];
        assert!(!add.to_string().contains("/usr/bin/id -u"), "{add}");
        // a hash of the wrong length, or not hexadecimal
        for command in [
            "r complete t t_complete cmd whitelist add --sha256 abcd /usr/bin/ls",
            "r complete t t_complete cmd whitelist add --sha512 zz /usr/bin/ls",
        ] {
            assert!(ctx.run_command(command).is_err(), "{command}");
        }
    }

    /// The password option of `level`, as (tries, delay in seconds, unknown fields).
    fn password(ctx: &TestContext, level: Level) -> Option<(Option<u8>, Option<i64>, usize)> {
        ctx.opt(level)
            .as_ref()
            .borrow()
            .password
            .as_ref()
            .map(|password| {
                (
                    password.tries.map(std::num::NonZeroU8::get),
                    password.delay.map(|delay| delay.as_secs()),
                    password.extra_fields.len(),
                )
            })
    }

    #[test]
    fn test_options_password() {
        let name = "options_password";
        let (mut ctx, _defer) = TestContext::new(name);
        // at each level; set changes the fields given and keeps the others
        ctx.assert_command_success("o password set --tries 5 --delay 00:00:10");
        ctx.assert_command_success("r complete o password set --tries=4");
        ctx.assert_command_success("r complete t t_complete o password set -d 2");
        assert_eq!(password(&ctx, Level::Global), Some((Some(5), Some(10), 0)));
        assert_eq!(password(&ctx, Level::Role), Some((Some(4), None, 0)));
        assert_eq!(password(&ctx, Level::Task), Some((None, Some(2), 0)));
        ctx.assert_command_success("o password set --delay 1:00");
        assert_eq!(password(&ctx, Level::Global), Some((Some(5), Some(60), 0)));
        // unset removes the fields named, then the option once nothing is left
        ctx.assert_command_success("o password unset --tries");
        assert_eq!(password(&ctx, Level::Global), Some((None, Some(60), 0)));
        ctx.assert_command_success("o password unset -d");
        assert_eq!(password(&ctx, Level::Global), None);
        // a field that this version does not know is kept
        ctx.opt(Level::Role)
            .as_ref()
            .borrow_mut()
            .password
            .as_mut()
            .unwrap()
            .extra_fields
            .insert("future".into(), Value::from(1));
        ctx.assert_command_success("r complete o password unset --tries");
        assert_eq!(password(&ctx, Level::Role), Some((None, None, 1)));
        ctx.assert_command_success("r complete o password set --tries 4");
        assert_eq!(password(&ctx, Level::Role), Some((Some(4), None, 1)));
        // refused, without a change
        for command in [
            "o password set --tries 0",
            "o password set --tries 256",
            "o password set --tries",
            "o password set --delay",
            "o password set --delay 153722867280912930:59:59",
        ] {
            assert!(ctx.run_command(command).is_err(), "{command}");
        }
        assert_eq!(password(&ctx, Level::Global), None);
        ctx.assert_command_no_change("r complete t t_complete o show password");
        // what is saved is what dosr reads
        ctx.settings.save_all().unwrap();
        let saved: Value =
            serde_json::from_str(&fs::read_to_string(format!("{RAR_CFG_PATH}.{name}")).unwrap())
                .unwrap();
        let role = saved["roles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|role| role["name"] == "complete")
            .unwrap();
        assert_eq!(
            role["options"]["password"],
            serde_json::json!({"tries": 4, "future": 1})
        );
        let task = role["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|task| task["name"] == "t_complete")
            .unwrap();
        assert_eq!(
            task["options"]["password"],
            serde_json::json!({"delay": "00:00:02"})
        );
        assert!(saved["options"].get("password").is_none());
    }

    /// The tty option of `level`, as (owner, unknown fields).
    fn tty(ctx: &TestContext, level: Level) -> Option<(Option<TtyOwner>, usize)> {
        ctx.opt(level)
            .as_ref()
            .borrow()
            .tty
            .as_ref()
            .map(|tty| (tty.owner, tty.extra_fields.len()))
    }

    #[test]
    fn test_options_tty() {
        let name = "options_tty";
        let (mut ctx, _defer) = TestContext::new(name);
        ctx.assert_command_success("o tty owner target");
        ctx.assert_command_success("r complete o tty owner caller");
        ctx.assert_command_success("r complete t t_complete o tty owner target");
        assert_eq!(tty(&ctx, Level::Global), Some((Some(TtyOwner::Target), 0)));
        assert_eq!(tty(&ctx, Level::Role), Some((Some(TtyOwner::Caller), 0)));
        assert_eq!(tty(&ctx, Level::Task), Some((Some(TtyOwner::Target), 0)));
        // unset removes the option, unless it has fields that this version does not know
        ctx.assert_command_success("o tty owner unset");
        assert_eq!(tty(&ctx, Level::Global), None);
        ctx.opt(Level::Role)
            .as_ref()
            .borrow_mut()
            .tty
            .as_mut()
            .unwrap()
            .extra_fields
            .insert("future".into(), Value::from(1));
        ctx.assert_command_success("r complete o tty owner unset");
        assert_eq!(tty(&ctx, Level::Role), Some((None, 1)));
        ctx.assert_command_success("r complete o tty owner target");
        assert_eq!(tty(&ctx, Level::Role), Some((Some(TtyOwner::Target), 1)));
        // refused, without a change; "t" stays the alias of timeout
        for command in ["o tty owner root", "o tty owner", "o tty target", "o tty"] {
            assert!(ctx.run_command(command).is_err(), "{command}");
        }
        assert_eq!(tty(&ctx, Level::Global), None);
        ctx.assert_command_success("o t set --type tty");
        ctx.assert_command_no_change("r complete t t_complete o show tty");
        // what is saved is what dosr reads
        ctx.settings.save_all().unwrap();
        let saved: Value =
            serde_json::from_str(&fs::read_to_string(format!("{RAR_CFG_PATH}.{name}")).unwrap())
                .unwrap();
        let role = saved["roles"]
            .as_array()
            .unwrap()
            .iter()
            .find(|role| role["name"] == "complete")
            .unwrap();
        assert_eq!(
            role["options"]["tty"],
            serde_json::json!({"owner": "target", "future": 1})
        );
        let task = role["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|task| task["name"] == "t_complete")
            .unwrap();
        assert_eq!(
            task["options"]["tty"],
            serde_json::json!({"owner": "target"})
        );
        assert!(saved["options"].get("tty").is_none());
        assert_eq!(saved["options"]["timeout"]["type"], "tty");
    }

    #[test]
    fn test_all_main() {
        let (mut ctx, _defer) = TestContext::new("all_main");

        // Test --help command (should not change anything)
        ctx.assert_command_no_change("--help");

        // Test role creation
        ctx.assert_command_success("r r1 create");

        // Test role deletion
        ctx.assert_command_success("r complete delete");
    }
    #[test]
    fn test_r_complete_show_actors() {
        let (mut ctx, _defer) = TestContext::new("r_complete_show_actors");

        // Test show commands (should not change anything)
        ctx.assert_command_no_change("r complete show actors");
        ctx.assert_command_no_change("r complete show tasks");
        ctx.assert_command_no_change("r complete show all");

        // Test purge actors command (should make changes)
        ctx.assert_command_success("r complete purge actors");
    }
    #[test]
    fn test_purge_tasks() {
        let (mut ctx, _defer) = TestContext::new("purge_tasks");

        // Test purge tasks command (should make changes)
        ctx.assert_command_success("r complete purge tasks");
    }
    #[test]
    fn test_r_complete_purge_all() {
        let (mut ctx, _defer) = TestContext::new("r_complete_purge_all");

        // Test purge all command (should make changes)
        ctx.assert_command_success("r complete purge all");
    }
    #[test]
    fn test_r_complete_grant_u_user1_g_group1_g_group2_group3() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_grant_u_user1_g_group1_g_group2_group3");

        // Test grant command (should make changes)
        ctx.assert_command_success("r complete grant -u user1 -g group1 -g group2&group3");

        // Verify actors were added
        ctx.assert_actor_exists(&SActor::user("user1").build());
        ctx.assert_actor_exists(&SActor::group("group1").build());
        ctx.assert_actor_exists(&SActor::group(["group2", "group3"]).build());

        // Test revoke command (should make changes)
        ctx.assert_command_success("r complete revoke -u user1 -g group1 -g group2&group3");

        // Verify actors were removed
        ctx.assert_actor_not_exists(&SActor::user("user1").build());
        ctx.assert_actor_not_exists(&SActor::group("group1").build());
        ctx.assert_actor_not_exists(&SActor::group(["group2", "group3"]).build());
    }
    #[test]
    fn test_r_complete_task_t_complete_show_all() {
        let (mut ctx, _defer) = TestContext::new("r_complete_task_t_complete_show_all");

        // Test show commands (should not change anything)
        ctx.assert_command_no_change("r complete task t_complete show all");
        ctx.assert_command_no_change("r complete task t_complete show cmd");
        ctx.assert_command_no_change("r complete task t_complete show cred");

        // Test purge all command (should make changes)
        ctx.assert_command_success("r complete task t_complete purge all");
    }
    #[test]
    fn test_r_complete_task_t_complete_purge_cmd() {
        let (mut ctx, _defer) = TestContext::new("r_complete_task_t_complete_purge_cmd");

        // Test purge cmd command (should make changes)
        ctx.assert_command_success("r complete task t_complete purge cmd");
    }
    #[test]
    fn test_r_complete_task_t_complete_purge_cred() {
        let (mut ctx, _defer) = TestContext::new("r_complete_task_t_complete_purge_cred");

        // Test purge cred command (should make changes)
        ctx.assert_command_success("r complete task t_complete purge cred");

        debug!("=====");
        let task_count = ctx.task_count();
        ctx.assert_command_success("r complete t t1 add");
        assert_eq!(ctx.task_count(), task_count + 1);

        ctx.assert_command_success("r complete t t1 del");
        assert_eq!(ctx.task_count(), task_count);
    }
    #[test]
    fn test_r_complete_t_t_complete_cmd_setpolicy_deny_all() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_cmd_setpolicy_deny_all");

        ctx.assert_command_success("r complete t t_complete cmd setpolicy deny-all");
        ctx.assert_command_default_behavior(Some(SetBehavior::None));
    }
    #[test]
    fn test_r_complete_t_t_complete_cmd_setpolicy_allow_all() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_cmd_setpolicy_allow_all");

        ctx.assert_command_success("r complete t t_complete cmd setpolicy allow-all");
        ctx.assert_command_default_behavior(Some(SetBehavior::All));
    }
    #[test]
    fn test_r_complete_t_t_complete_cmd_whitelist_add_super_command_with_spaces() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_cmd_whitelist_add_super_command_with_spaces");

        let command = SCommand::Simple("super command with spaces".to_string());

        // Test whitelist add
        ctx.assert_command_success(
            "r complete t t_complete cmd whitelist add super command with spaces",
        );
        ctx.assert_command_contains(&command);

        // Test blacklist add
        ctx.assert_command_success(
            "r complete t t_complete cmd blacklist add super command with spaces",
        );
        ctx.assert_command_blacklist_contains(&command);

        // Test whitelist del
        ctx.assert_command_success(
            "r complete t t_complete cmd whitelist del super command with spaces",
        );
        ctx.assert_command_not_contains(&command);
    }
    #[test]
    fn test_cred_setgid_from() {
        let (mut ctx, _defer) = TestContext::new("cred_setgid_from");
        let setgid = |ctx: &TestContext| {
            serde_json::to_value(&ctx.task().as_ref().borrow().cred.setgid).unwrap()
        };
        ctx.assert_command_success("r complete t t_complete cred unset --setgid group1");
        // a task without setgid gets a selector with from
        ctx.assert_command_success("r complete t t_complete cred set --setgid-from caller");
        assert_eq!(
            setgid(&ctx),
            serde_json::json!({"default": "none", "from": "caller"})
        );
        // forcing groups and taking them from someone cannot go together
        assert!(
            ctx.run_command(
                "r complete t t_complete cred set --setgid group1 --setgid-from caller"
            )
            .is_err()
        );
        // a selector keeps its fields, only from changes
        ctx.task().as_ref().borrow_mut().cred.setgid = Some(SGroupsEither::GroupSelector(
            SSetgidSet::builder(SetBehavior::None)
                .add([SGroups::from(vec![
                    rootasrole_core::database::actor::SGroupType::from("adm"),
                ])])
                .build(),
        ));
        ctx.assert_command_success("r complete t t_complete cred set --setgid-from=target");
        assert_eq!(
            setgid(&ctx),
            serde_json::json!({"default": "none", "add": ["adm"], "from": "target"})
        );
        ctx.assert_command_success("r complete t t_complete cred unset --setgid-from target");
        assert_eq!(
            setgid(&ctx),
            serde_json::json!({"default": "none", "add": ["adm"]})
        );
        // a selector with nothing else than from is removed with it
        ctx.assert_command_success("r complete t t_complete cred unset --setgid group1");
        ctx.assert_command_success("r complete t t_complete cred set --setgid-from caller");
        ctx.assert_command_success("r complete t t_complete cred unset --setgid-from caller");
        ctx.assert_setgid_is_none();
        assert!(
            ctx.run_command("r complete t t_complete cred unset --setgid-from caller")
                .is_err()
        );
    }

    #[test]
    fn test_cmd_whitelist_keeps_a_regular_expression_as_typed() {
        let (mut ctx, _defer) =
            TestContext::new("cmd_whitelist_keeps_a_regular_expression_as_typed");
        let prefix = ["r", "complete", "t", "t_complete", "cmd", "whitelist"];
        let typed = "/usr/bin/tail ^(-n [0-9]+|-f) /var/log/caddy/[^/ ]+$";
        let command = SCommand::Simple(typed.to_string());

        // quoted as one argument by the shell
        ctx.assert_command_vec_success([&prefix[..], &["add", typed]].concat());
        ctx.assert_command_contains(&command);
        // dosr reads it as a regular expression, with the same rule of rootasrole-core
        let (_, args) = rootasrole_core::database::command::split_command(typed).unwrap();
        assert_eq!(
            rootasrole_core::database::command::regex_arguments(args),
            Some("^(-n [0-9]+|-f) /var/log/caddy/[^/ ]+$")
        );

        // del finds it, typed as several arguments
        ctx.assert_command_vec_success(
            [
                &prefix[..],
                &[
                    "del",
                    "/usr/bin/tail",
                    "^(-n [0-9]+|-f)",
                    "/var/log/caddy/[^/ ]+$",
                ],
            ]
            .concat(),
        );
        ctx.assert_command_not_contains(&command);

        // a backslash is kept, where shell splitting removes it
        let escaped = r"/usr/bin/tail ^-f /var/log/caddy/access\.log$";
        ctx.assert_command_vec_success([&prefix[..], &["add", escaped]].concat());
        ctx.assert_command_contains(&SCommand::Simple(escaped.to_string()));
    }
    #[test]
    fn test_r_complete_t_t_complete_cmd_blacklist_del_super_command_with_spaces() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_cmd_blacklist_del_super_command_with_spaces");

        let command = SCommand::Simple("super command with spaces".to_string());
        let args = vec![
            "r",
            "complete",
            "t",
            "t_complete",
            "cmd",
            "blacklist",
            "del",
            "super",
            "command",
            "with",
            "spaces",
        ];

        ctx.assert_command_vec_success(args);
        ctx.assert_command_blacklist_not_contains(&command);
    }
    #[test]
    fn test_r_complete_t_t_complete_cred_set_caps_cap_dac_override_cap_sys_admin_cap_sys_boot_setuid_user1_setgid_group1_group2()
     {
        let (mut ctx, _defer) = TestContext::new(
            "r_complete_t_t_complete_cred_set_caps_cap_dac_override_cap_sys_admin_cap_sys_boot_setuid_user1_setgid_group1_group2",
        );

        // Test cred set command
        ctx.assert_command_success("r complete t t_complete cred set --caps cap_dac_override,cap_sys_admin,cap_sys_boot --setuid user1 --setgid group1,group2");

        // Verify capabilities
        ctx.assert_capability_default_behavior_is_none();
        ctx.assert_capability_has(Cap::DAC_OVERRIDE);
        ctx.assert_capability_has(Cap::SYS_ADMIN);
        ctx.assert_capability_has(Cap::SYS_BOOT);
        ctx.assert_capability_sub_size(0);
        ctx.assert_capability_add_size(3);

        // Test cred unset command
        ctx.assert_command_success("r complete t t_complete cred unset --caps cap_dac_override,cap_sys_admin,cap_sys_boot --setuid user1 --setgid group1,group2");

        // Verify everything is cleared
        ctx.assert_capability_add_is_empty();
        ctx.assert_setuid_is_none();
        ctx.assert_setgid_is_none();
    }
    #[test]
    fn test_r_complete_t_t_complete_cred_caps_setpolicy_deny_all() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_cred_caps_setpolicy_deny_all");

        ctx.assert_command_success("r complete t t_complete cred caps setpolicy deny-all");
        ctx.assert_capability_default_behavior(SetBehavior::None);
    }
    #[test]
    fn test_r_complete_t_t_complete_cred_caps_setpolicy_allow_all() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_cred_caps_setpolicy_allow_all");

        ctx.assert_command_success("r complete t t_complete cred caps setpolicy allow-all");
        ctx.assert_capability_default_behavior(SetBehavior::All);
    }
    #[test]
    fn test_r_complete_t_t_complete_cred_caps_whitelist_add_cap_dac_override_cap_sys_admin_cap_sys_boot()
     {
        let (mut ctx, _defer) = TestContext::new(
            "r_complete_t_t_complete_cred_caps_whitelist_add_cap_dac_override_cap_sys_admin_cap_sys_boot",
        );

        ctx.assert_command_success("r complete t t_complete cred caps whitelist add cap_dac_override cap_sys_admin cap_sys_boot");
        ctx.assert_capability_has(Cap::DAC_OVERRIDE);
        ctx.assert_capability_has(Cap::SYS_ADMIN);
        ctx.assert_capability_has(Cap::SYS_BOOT);
    }
    #[test]
    fn test_r_complete_t_t_complete_cred_caps_blacklist_add_cap_dac_override_cap_sys_admin_cap_sys_boot()
     {
        let (mut ctx, _defer) = TestContext::new(
            "r_complete_t_t_complete_cred_caps_blacklist_add_cap_dac_override_cap_sys_admin_cap_sys_boot",
        );

        // Test blacklist add
        ctx.assert_command_success("r complete t t_complete cred caps blacklist add cap_dac_override cap_sys_admin cap_sys_boot");
        ctx.assert_capability_sub_has(Cap::DAC_OVERRIDE);
        ctx.assert_capability_sub_has(Cap::SYS_ADMIN);
        ctx.assert_capability_sub_has(Cap::SYS_BOOT);

        debug!("=====");
        // Test whitelist del
        ctx.assert_command_success("r complete t t_complete cred caps whitelist del cap_dac_override cap_sys_admin cap_sys_boot");
        ctx.assert_capability_add_not_has(Cap::DAC_OVERRIDE);
        ctx.assert_capability_add_not_has(Cap::SYS_ADMIN);
        ctx.assert_capability_add_not_has(Cap::SYS_BOOT);

        debug!("=====");
        // Test blacklist del
        ctx.assert_command_success("r complete t t_complete cred caps blacklist del cap_dac_override cap_sys_admin cap_sys_boot");
        ctx.assert_capability_sub_not_has(Cap::DAC_OVERRIDE);
        ctx.assert_capability_sub_not_has(Cap::SYS_ADMIN);
        ctx.assert_capability_sub_not_has(Cap::SYS_BOOT);
    }
    #[test]
    fn test_options_show_all() {
        let (mut ctx, _defer) = TestContext::new("options_show_all");

        // Test show commands (should not change anything)
        ctx.assert_command_no_change("options show all");
        ctx.assert_command_no_change("r complete options show path");
        ctx.assert_command_no_change("r complete options show bounding");
    }
    #[test]
    fn test_r_complete_t_t_complete_options_show_env() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_options_show_env");

        // Test show commands (should not change anything)
        ctx.assert_command_no_change("r complete t t_complete options show env");
        ctx.assert_command_no_change("r complete t t_complete options show root");
        ctx.assert_command_no_change("r complete t t_complete options show bounding");

        // Test path set command (should make changes)
        ctx.assert_command_success("r complete t t_complete o path set /usr/bin:/bin");
    }
    #[test]
    fn test_r_complete_t_t_complete_o_path_setpolicy_delete_all() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_o_path_setpolicy_delete_all");

        ctx.assert_command_success("r complete t t_complete o path setpolicy delete-all");
        ctx.assert_path_default_behavior(PathBehavior::Delete);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_path_setpolicy_keep_unsafe() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_o_path_setpolicy_keep_unsafe");

        ctx.assert_command_success("r complete t t_complete o path setpolicy keep-unsafe");
        ctx.assert_path_default_behavior(PathBehavior::KeepUnsafe);

        ctx.assert_command_success("r complete t t_complete o path setpolicy keep-safe");
        ctx.assert_path_default_behavior(PathBehavior::KeepSafe);

        debug!("=====");
        ctx.assert_command_success("r complete t t_complete o path setpolicy inherit");
        ctx.assert_path_default_behavior(PathBehavior::Inherit);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_path_whitelist_add() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_path_whitelist_add");

        // Test whitelist add
        ctx.assert_command_success("r complete t t_complete o path whitelist add /usr/bin:/bin");
        ctx.assert_path_whitelist_contains("/usr/bin");
        ctx.assert_path_whitelist_contains("/bin");

        // Test whitelist del
        ctx.assert_command_success("r complete t t_complete o path whitelist del /usr/bin:/bin");
        ctx.assert_path_whitelist_not_contains("/usr/bin");
        ctx.assert_path_whitelist_not_contains("/bin");

        debug!("=====");
        // Test whitelist purge
        ctx.assert_command_success("r complete t t_complete o path whitelist purge");
        ctx.assert_path_whitelist_is_empty();

        debug!("=====");
        // Test whitelist set
        ctx.assert_command_success("r complete t t_complete o path whitelist set /usr/bin:/bin");
        ctx.assert_path_whitelist_contains("/usr/bin");
        ctx.assert_path_whitelist_contains("/bin");
        ctx.assert_path_whitelist_len(2);

        debug!("=====");
        // Test blacklist set
        ctx.assert_command_success("r complete t t_complete o path blacklist set /usr/bin:/bin");

        debug!("=====");
        // Test blacklist add
        ctx.assert_command_success("r complete t t_complete o path blacklist add /tmp");
        ctx.assert_path_blacklist_contains("/tmp");

        // Test blacklist del
        ctx.assert_command_success("r complete t t_complete o path blacklist del /usr/bin:/bin");
        ctx.assert_path_blacklist_len(1);
        ctx.assert_path_blacklist_contains("/tmp");
        ctx.assert_path_blacklist_not_contains("/usr/bin");
        ctx.assert_path_blacklist_not_contains("/bin");
    }
    #[test]
    fn test_r_complete_t_t_complete_o_path_blacklist_purge() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_path_blacklist_purge");

        ctx.assert_command_success("r complete t t_complete o path blacklist purge");
    }

    #[test]
    fn test_r_complete_t_t_complete_o_workdir_set() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_workdir_set");

        ctx.assert_command_success("r complete t t_complete o workdir set /home/user");
        ctx.assert_workdir_is_path("/home/user");
    }

    #[test]
    fn test_r_complete_t_t_complete_o_workdir_setpolicy() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_workdir_setpolicy");

        ctx.assert_command_success("r complete t t_complete o workdir setpolicy all");
        ctx.assert_workdir_default_behavior(WorkdirBehavior::Blacklist);

        ctx.assert_command_success("r complete t t_complete o workdir setpolicy none");
        ctx.assert_workdir_default_behavior(WorkdirBehavior::Allowlist);

        ctx.assert_command_success("r complete t t_complete o workdir setpolicy inherit");
        ctx.assert_workdir_default_behavior(WorkdirBehavior::Inherit);
    }

    #[test]
    fn test_r_complete_t_t_complete_o_workdir_whitelist_add() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_workdir_whitelist_add");

        ctx.assert_command_success("r complete t t_complete o workdir whitelist add /home/user");
        ctx.assert_workdir_whitelist_contains("/home/user");

        ctx.assert_command_success("r complete t t_complete o workdir whitelist del /home/user");
        ctx.assert_workdir_whitelist_not_contains("/home/user");

        ctx.assert_command_success(
            "r complete t t_complete o workdir whitelist set /home/user:/tmp",
        );
        ctx.assert_workdir_whitelist_contains("/home/user");
        ctx.assert_workdir_whitelist_contains("/tmp");
        ctx.assert_workdir_whitelist_len(2);

        ctx.assert_command_success("r complete t t_complete o workdir whitelist purge");
        ctx.assert_workdir_whitelist_is_empty();
    }

    #[test]
    fn test_r_complete_t_t_complete_o_workdir_blacklist_add() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_workdir_blacklist_add");

        ctx.assert_command_success("r complete t t_complete o workdir blacklist set /home/user");
        ctx.assert_workdir_blacklist_contains("/home/user");
        ctx.assert_workdir_blacklist_len(1);

        ctx.assert_command_success("r complete t t_complete o workdir blacklist add /tmp");
        ctx.assert_workdir_blacklist_contains("/tmp");
        ctx.assert_workdir_blacklist_len(2);

        ctx.assert_command_success("r complete t t_complete o workdir blacklist del /home/user");
        ctx.assert_workdir_blacklist_not_contains("/home/user");
        ctx.assert_workdir_blacklist_contains("/tmp");
        ctx.assert_workdir_blacklist_len(1);

        ctx.assert_command_success("r complete t t_complete o workdir blacklist purge");
        ctx.assert_workdir_blacklist_len(0);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_keep_only_myvar_var2() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_o_env_keep_only_MYVAR_VAR2");

        ctx.assert_command_success("r complete t t_complete o env keep-only MYVAR,VAR2");
        ctx.assert_env_default_behavior_is_delete();
        ctx.assert_env_keep_contains("MYVAR");
        ctx.assert_env_keep_contains("VAR2");
        ctx.assert_env_keep_len(2);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_delete_only_myvar_var2() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_o_env_delete_only_MYVAR_VAR2");

        ctx.assert_command_success("r complete t t_complete o env delete-only MYVAR,VAR2");
        ctx.assert_env_default_behavior_is_keep();
        ctx.assert_env_delete_contains("MYVAR");
        ctx.assert_env_delete_contains("VAR2");
        ctx.assert_env_delete_len(2);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_set_myvar_value_var2_value2() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_o_env_set_MYVAR_value_VAR2_value2");

        ctx.assert_command_success(
            r#"r complete t t_complete o env set MYVAR=value,VAR2="value2""#,
        );
        ctx.assert_env_set_key_value("MYVAR", "value");
        ctx.assert_env_set_key_value("VAR2", "value2");
        ctx.assert_env_set_len(2);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_add_myvar_value_var2_value2() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_o_env_add_MYVAR_value_VAR2_value2");

        // Test setlist set
        ctx.assert_command_success(r"r complete t t_complete o env setlist set VAR3=value3");

        // Test setlist add
        ctx.assert_command_success(
            r#"r complete t t_complete o env setlist add MYVAR=value,VAR2="value2""#,
        );
        ctx.assert_env_set_key_value("MYVAR", "value");
        ctx.assert_env_set_key_value("VAR2", "value2");
        ctx.assert_env_set_key_value("VAR3", "value3");
        ctx.assert_env_set_len(3);

        // Test setlist del
        ctx.assert_command_success(r"r complete t t_complete o env setlist del MYVAR,VAR2");
        ctx.assert_env_set_len(1);
        ctx.assert_env_set_key_not_exists("MYVAR");
        ctx.assert_env_set_key_not_exists("VAR2");

        // Test setlist purge
        ctx.assert_command_success(r"r complete t t_complete o env setlist purge");
        ctx.assert_env_set_is_none();
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_setpolicy_delete_all() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_o_env_setpolicy_delete_all");

        ctx.assert_command_success("r complete t t_complete o env setpolicy delete-all");
        ctx.assert_env_default_behavior(EnvBehavior::Delete);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_setpolicy_keep_all() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_o_env_setpolicy_keep_all");

        ctx.assert_command_success("r complete t t_complete o env setpolicy keep-all");
        ctx.assert_env_default_behavior(EnvBehavior::Keep);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_setpolicy_inherit() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_env_setpolicy_inherit");

        ctx.assert_command_success("r complete t t_complete o env setpolicy inherit");
        ctx.assert_env_default_behavior(EnvBehavior::Inherit);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_whitelist_add_myvar() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_o_env_whitelist_add_MYVAR");

        // Test whitelist add
        ctx.assert_command_success("r complete t t_complete o env whitelist add MYVAR");
        ctx.assert_env_keep_contains("MYVAR");
        // Note: Length > 1 suggests there are default environment variables

        // Test whitelist del
        ctx.assert_command_success("r complete t t_complete o env whitelist del MYVAR");
        ctx.assert_env_keep_not_contains("MYVAR");

        debug!("=====");
        // Test whitelist set
        ctx.assert_command_success("r complete t t_complete o env whitelist set MYVAR");
        ctx.assert_env_keep_contains("MYVAR");
        ctx.assert_env_keep_len(1);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_whitelist_purge() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_env_whitelist_purge");

        ctx.assert_command_success("r complete t t_complete o env whitelist purge");
        ctx.assert_env_keep_is_none();
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_blacklist_add_myvar() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_o_env_blacklist_add_MYVAR");

        // Test blacklist add
        ctx.assert_command_success("r complete t t_complete o env blacklist add MYVAR");
        ctx.assert_env_delete_contains("MYVAR");

        // Test blacklist del
        ctx.assert_command_success("r complete t t_complete o env blacklist del MYVAR");
        ctx.assert_env_delete_not_contains("MYVAR");
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_blacklist_set_myvar() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_o_env_blacklist_set_MYVAR");

        ctx.assert_command_success("r complete t t_complete o env blacklist set MYVAR");
        ctx.assert_env_delete_contains("MYVAR");
        ctx.assert_env_delete_len(1);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_blacklist_purge() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_env_blacklist_purge");

        ctx.assert_command_success("r complete t t_complete o env blacklist purge");
        ctx.assert_env_delete_is_none();
    }
    #[test]
    fn test_r_complete_t_t_complete_o_env_checklist_add_myvar() {
        let (mut ctx, _defer) =
            TestContext::new("r_complete_t_t_complete_o_env_checklist_add_MYVAR");

        // Test checklist add
        ctx.assert_command_success("r complete t t_complete o env checklist add MYVAR");
        ctx.assert_env_check_contains("MYVAR");

        debug!("=====");
        // Test checklist del
        ctx.assert_command_success("r complete t t_complete o env checklist del MYVAR");
        ctx.assert_env_check_not_contains("MYVAR");

        debug!("=====");
        // Test checklist set
        ctx.assert_command_success("r complete t t_complete o env checklist set MYVAR");
        ctx.assert_env_check_contains("MYVAR");
        ctx.assert_env_check_len(1);

        debug!("=====");
        // Test checklist purge
        ctx.assert_command_success("r complete t t_complete o env checklist purge");
        ctx.assert_env_check_is_none();
    }
    #[test]
    fn test_r_complete_t_t_complete_o_root_privileged() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_root_privileged");

        // Test root privileged
        ctx.assert_command_success("r complete t t_complete o root privileged");
        ctx.assert_root_option(Some(&SPrivileged::Privileged));

        debug!("=====");
        // Test root user
        ctx.assert_command_success("r complete t t_complete o root user");
        ctx.assert_root_option(Some(&SPrivileged::User));

        debug!("=====");
        // Test root unset
        ctx.assert_command_success("r complete t t_complete o root unset");
        ctx.assert_root_option(None);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_bounding_strict() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_bounding_strict");

        ctx.assert_command_success("r complete t t_complete o bounding strict");
        ctx.assert_bounding_option(Some(&SBounding::Strict));
    }
    #[test]
    fn test_r_complete_t_t_complete_o_bounding_ignore() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_bounding_ignore");

        ctx.assert_command_success("r complete t t_complete o bounding ignore");
        ctx.assert_bounding_option(Some(&SBounding::Ignore));
    }
    #[test]
    fn test_r_complete_t_t_complete_o_bounding_inherit() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_bounding_inherit");

        ctx.assert_command_success("r complete t t_complete o bounding unset");
        ctx.assert_bounding_option(None);
    }
    #[test]
    fn test_r_complete_t_t_complete_o_auth_skip() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_auth_skip");

        // Test auth skip
        ctx.assert_command_success("r complete t t_complete o auth skip");
        ctx.assert_authentication_option(Some(&SAuthentication::Skip));

        debug!("=====");
        // Test auth perform
        ctx.assert_command_success("r complete t t_complete o auth perform");
        ctx.assert_authentication_option(Some(&SAuthentication::Perform));

        debug!("=====");
        // Test auth unset
        ctx.assert_command_success("r complete t t_complete o auth unset");
        ctx.assert_authentication_option(None);
    }

    #[test]
    fn test_r_complete_t_t_complete_o_execinfo() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_execinfo");

        // Test execinfo set
        ctx.assert_command_success("r complete t t_complete o execinfo show");
        ctx.assert_execinfo_option(Some(&SInfo::Show));

        ctx.assert_command_success("r complete t t_complete o execinfo hide");
        ctx.assert_execinfo_option(Some(&SInfo::Hide));

        debug!("=====");
        // Test execinfo unset
        ctx.assert_command_success("r complete t t_complete o execinfo unset");
        ctx.assert_execinfo_option(None);
    }

    #[test]
    fn test_r_complete_t_t_complete_o_umask() {
        let (mut ctx, _defer) = TestContext::new("r_complete_t_t_complete_o_umask");

        // Test umask set
        ctx.assert_command_success("r complete t t_complete o umask 027");
        ctx.assert_umask_option(Some(&0o27.into()));

        debug!("=====");
        // Test umask unset
        ctx.assert_command_success("r complete t t_complete o umask unset");
        ctx.assert_umask_option(None);
    }

    fn normalize_json_object(value: Value) -> Value {
        match value {
            Value::Object(map) => {
                let mut sorted_map = Map::new();
                let mut sorted_entries: Vec<_> = map.into_iter().collect();
                sorted_entries.sort_by(|a, b| a.0.cmp(&b.0));

                for (key, val) in sorted_entries {
                    sorted_map.insert(key, normalize_json_object(val));
                }
                Value::Object(sorted_map)
            }
            Value::Array(arr) => Value::Array(arr.into_iter().map(normalize_json_object).collect()),
            other => other,
        }
    }

    fn read_json(path: &str) -> Value {
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
    }

    fn upgrade(path: &str, command: &str) -> Result<bool, Box<dyn Error>> {
        let mut settings = FileSettings::write_all(path, path, StorageMethod::JSON).unwrap();
        main(&mut settings, command.split(' ')).call()
    }

    #[test]
    fn test_upgrade() {
        let path = format!("{RAR_CFG_PATH}.upgrade");
        let _cleanup = defer(|| {
            let _ = fs::remove_file(format!("{RAR_CFG_PATH}.upgrade"));
        });
        // saved by 4.0.2, with an environment regex
        fs::write(
            &path,
            format!(
                r#"{{"version":"4.0.2","storage":{{"method":"json","settings":{{"path":"{path}","immutable":false}}}},"options":{{"env":{{"check":["LC_.*"]}}}},"roles":[]}}"#
            ),
        )
        .unwrap();

        // --check fails and writes nothing
        assert!(upgrade(&path, "upgrade --check").is_err());
        let saved = read_json(&path);
        assert_eq!(saved["version"], "4.0.2");
        assert_eq!(
            saved["options"]["env"]["check"],
            serde_json::json!(["LC_.*"])
        );

        // upgrade saves the file itself, nothing is left for save_all
        assert!(!upgrade(&path, "upgrade").unwrap());
        let saved = read_json(&path);
        // written for the format, which this version reads
        assert_eq!(
            saved["version"],
            rootasrole_core::database::migrations::FORMAT_VERSION.to_string()
        );
        assert_eq!(
            saved["options"]["env"]["check"],
            serde_json::json!(["LC_*"])
        );

        // up to date: the file is not written again
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        assert!(!upgrade(&path, "upgrade --check").unwrap());
        assert!(!upgrade(&path, "upgrade").unwrap());
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
    }

    // the root file of the package 4.0.0 of Debian and Ubuntu, marked 3.2.0: chsr upgrade had no
    // migration path for it, and the package only logged the failure
    #[test]
    fn test_upgrade_the_root_file_of_the_package_4_0_0() {
        let path = format!("{RAR_CFG_PATH}.upgrade-3.2.0");
        let _cleanup = defer(|| {
            let _ = fs::remove_file(format!("{RAR_CFG_PATH}.upgrade-3.2.0"));
        });
        fs::write(
            &path,
            format!(
                r#"{{"version":"3.2.0","storage":{{"method":"json","settings":{{"path":"{path}","immutable":false}}}},"options":{{"env":{{"check":["LC_.*"]}}}},"roles":[{{"name":"r_root","actors":[{{"type":"user","name":"root"}}]}}]}}"#
            ),
        )
        .unwrap();
        assert!(!upgrade(&path, "upgrade").unwrap());
        let saved = read_json(&path);
        assert_eq!(
            saved["version"],
            rootasrole_core::database::migrations::FORMAT_VERSION.to_string()
        );
        assert_eq!(
            saved["options"]["env"]["check"],
            serde_json::json!(["LC_*"])
        );
        assert_eq!(saved["roles"][0]["name"], "r_root");

        // no way back to 3.2.0: nothing is written
        let before = fs::read_to_string(&path).unwrap();
        assert!(upgrade(&path, "upgrade --to 3.2.0").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
    }

    // chsr upgrade writes nothing with --check, nor when the policy is up to date: an upgrade of
    // the package through dosr, without CAP_LINUX_IMMUTABLE, cannot open an immutable policy for
    // writing
    #[test]
    fn test_upgrade_access() {
        let current = rootasrole_core::PACKAGE_VERSION.to_string();
        for (command, access) in [
            ("upgrade --check".to_string(), Some(UpgradeAccess::Read)),
            (
                "upgrade --check --to 4.1.0".into(),
                Some(UpgradeAccess::Read),
            ),
            ("upgrade".into(), Some(UpgradeAccess::ReadFirst)),
            (
                format!("upgrade --to {current}"),
                Some(UpgradeAccess::ReadFirst),
            ),
            ("upgrade --to 4.1.0".into(), Some(UpgradeAccess::Write)),
            ("r r1 add".into(), None),
            ("upgrade --unknown".into(), None),
        ] {
            assert_eq!(upgrade_access(command.split(' ')), access, "{command}");
        }
    }

    #[test]
    fn test_upgrade_reads_an_up_to_date_policy_only() {
        let path = format!("{RAR_CFG_PATH}.upgrade_read");
        let _cleanup = defer(|| {
            let _ = fs::remove_file(format!("{RAR_CFG_PATH}.upgrade_read"));
        });
        let upgrade_read = |command: &str| {
            let mut settings =
                FileSettings::read_all(path.as_str(), path.as_str(), StorageMethod::JSON).unwrap();
            let has_migration = settings.has_migration();
            (
                has_migration,
                main(&mut settings, command.split(' ')).call(),
            )
        };
        // read as it is: 4.1.0, and not writable, like an immutable file without
        // CAP_LINUX_IMMUTABLE
        fs::write(
            &path,
            format!(
                r#"{{"version":"4.1.0","storage":{{"method":"json","settings":{{"path":"{path}","immutable":false}}}},"roles":[]}}"#
            ),
        )
        .unwrap();
        fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o400)).unwrap();
        let before = fs::read_to_string(&path).unwrap();
        for command in ["upgrade --check", "upgrade"] {
            let (has_migration, result) = upgrade_read(command);
            assert!(!has_migration, "{command}");
            assert!(!result.unwrap(), "{command}");
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
        // an older one is to upgrade: --check tells it, chsr opens it for writing
        fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
        fs::write(&path, before.replace("4.1.0", "4.0.3")).unwrap();
        let (has_migration, result) = upgrade_read("upgrade --check");
        assert!(has_migration);
        assert!(result.is_err());
    }

    #[test]
    fn test_upgrade_policy_directory() {
        let path = format!("{RAR_CFG_PATH}.upgrade_dir");
        let dir = format!("{path}.d");
        let _cleanup = defer(|| {
            let _ = fs::remove_file(format!("{RAR_CFG_PATH}.upgrade_dir"));
            let _ = fs::remove_dir_all(format!("{RAR_CFG_PATH}.upgrade_dir.d"));
        });
        let version = rootasrole_core::PACKAGE_VERSION;
        fs::write(
            &path,
            format!(
                r#"{{"version":"{version}","storage":{{"method":"json","settings":{{"path":"{dir}","immutable":false}}}}}}"#
            ),
        )
        .unwrap();
        fs::create_dir_all(&dir).unwrap();
        let policy = format!("{dir}/policy.json");
        fs::write(
            &policy,
            r#"{"version":"4.0.2","options":{"env":{"keep":["^HOME$"]}},"roles":[]}"#,
        )
        .unwrap();
        // not convertible, the file cannot be loaded
        let invalid = format!("{dir}/invalid.json");
        fs::write(
            &invalid,
            r#"{"version":"4.0.3","options":{"env":{"keep":["PS[1-4]"]}},"roles":[]}"#,
        )
        .unwrap();
        let root = fs::read_to_string(&path).unwrap();

        assert!(upgrade(&path, "upgrade --check").is_err());
        assert_eq!(read_json(&policy)["version"], "4.0.2");

        // the file that cannot be loaded is reported, the other one is upgraded
        assert!(upgrade(&path, "upgrade").is_err());
        let saved = read_json(&policy);
        assert_eq!(
            saved["version"],
            rootasrole_core::database::migrations::FORMAT_VERSION.to_string()
        );
        assert_eq!(saved["options"]["env"]["keep"], serde_json::json!(["HOME"]));
        assert_eq!(
            read_json(&invalid)["options"]["env"]["keep"],
            serde_json::json!(["PS[1-4]"])
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), root);
    }

    // chsr upgrade --to writes every file for an older version, with the migrations down that
    // only this version knows: no command did, the policy of a downgraded RootAsRole kept the
    // words of this version, which 4.1.0 reads with another meaning (`^start|stop$`)
    #[test]
    fn test_upgrade_to_an_older_version() {
        let path = format!("{RAR_CFG_PATH}.upgrade_to");
        let _cleanup = defer(|| {
            let _ = fs::remove_file(format!("{RAR_CFG_PATH}.upgrade_to"));
        });
        let version = rootasrole_core::PACKAGE_VERSION.to_string();
        let written = serde_json::json!({
            "version": version,
            "storage": {"method": "json", "settings": {"path": path, "immutable": false}},
            "options": {"password": {"tries": 2}, "tty": {"owner": "target"}, "env": {"check": ["LC_*"]}},
            "roles": [{"name": "r", "tasks": [{
                "name": "t",
                "cred": {"setuid": "nobody", "setgid": {"from": "caller"}},
                "commands": ["/usr/bin/systemctl ^start|stop$"]
            }]}]
        });
        fs::write(&path, written.to_string()).unwrap();
        let unchanged = |command: &str| {
            let before = fs::read_to_string(&path).unwrap();
            let result = upgrade(&path, command);
            assert_eq!(fs::read_to_string(&path).unwrap(), before, "{command}");
            result
        };
        // a newer version, one without a migration path, not a version, --check
        let newer = format!("{}.0.0", rootasrole_core::PACKAGE_VERSION.major + 1);
        for to in [newer.as_str(), "3.0.0", "4.1", "4.1.0 --check"] {
            assert!(unchanged(&format!("upgrade --to {to}")).is_err(), "{to}");
        }
        assert!(unchanged("upgrade --check --to 4.1.0").is_err());
        // the current version: chsr upgrade, nothing to do
        assert!(!unchanged(&format!("upgrade --to {version}")).unwrap());

        assert!(!upgrade(&path, "upgrade --to 4.1.0").unwrap());
        let saved = read_json(&path);
        assert_eq!(saved["version"], "4.1.0");
        assert_eq!(
            saved["options"],
            serde_json::json!({"env": {"check": ["LC_*"]}})
        );
        let task = &saved["roles"][0]["tasks"][0];
        assert_eq!(task["cred"], serde_json::json!({"setuid": "nobody"}));
        assert_eq!(
            task["commands"],
            serde_json::json!(["/usr/bin/systemctl ^(?:start|stop)$"])
        );
        // this version reads it as it is: chsr upgrade has nothing to write, the file keeps
        // its version, and what 4.1.0 does not know is lost
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        assert!(!upgrade(&path, "upgrade --check").unwrap());
        assert!(!upgrade(&path, "upgrade").unwrap());
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
        assert_eq!(read_json(&path)["version"], "4.1.0");
        assert_eq!(read_json(&path)["options"], saved["options"]);

        // below 4.1.0, the words change: dosr of this version reads the policy only through
        // its migrations until the older version is installed
        assert!(!upgrade(&path, "upgrade --to 4.0.3").unwrap());
        let saved = read_json(&path);
        assert_eq!(saved["version"], "4.0.3");
        assert_eq!(
            saved["options"]["env"]["check"],
            serde_json::json!(["LC_.*"])
        );
    }

    // a policy directory in CBOR, whose short keys the migrations down must know too
    #[test]
    fn test_upgrade_to_an_older_version_of_a_cbor_directory() {
        let path = format!("{RAR_CFG_PATH}.upgrade_to_dir");
        let dir = format!("{path}.d");
        let _cleanup = defer(|| {
            let _ = fs::remove_file(format!("{RAR_CFG_PATH}.upgrade_to_dir"));
            let _ = fs::remove_dir_all(format!("{RAR_CFG_PATH}.upgrade_to_dir.d"));
        });
        let version = rootasrole_core::PACKAGE_VERSION.to_string();
        fs::write(
            &path,
            serde_json::json!({
                "version": version,
                "storage": {"method": "cbor", "settings": {"path": dir, "immutable": false}}
            })
            .to_string(),
        )
        .unwrap();
        fs::create_dir_all(&dir).unwrap();
        let file = format!("{dir}/policy.bin");
        let policy = serde_json::json!({
            "version": version,
            "options": {"umask": "077"},
            "roles": [{"name": "r", "options": {"tty": {"owner": "target"}}, "tasks": [{
                "name": "t",
                "options": {"password": {"tries": 1}},
                "commands": ["/usr/bin/id"]
            }]}]
        });
        fs::write(&file, cbor4ii::serde::to_vec(Vec::new(), &policy).unwrap()).unwrap();
        let root = fs::read_to_string(&path).unwrap();

        assert!(!upgrade(&path, "upgrade --to 4.1.0").unwrap());
        let saved: Value = cbor4ii::serde::from_slice(&fs::read(&file).unwrap()).unwrap();
        assert_eq!(saved["version"], "4.1.0");
        let text = saved.to_string();
        assert!(
            !text.contains("password") && !text.contains("tty"),
            "{text}"
        );
        assert!(
            text.contains("077") && text.contains("/usr/bin/id"),
            "{text}"
        );
        // the root file holds no policy: only its version changes
        let mut expected: Value = serde_json::from_str(&root).unwrap();
        expected["version"] = Value::from("4.1.0");
        assert_eq!(
            normalize_json_object(read_json(&path)),
            normalize_json_object(expected)
        );
    }

    // the root file names a policy where chsr loads no file: a file that does not exist, an empty
    // directory, or one whose files cannot be loaded; chsr edited the policy of the root file,
    // which dosr does not read (it reads none there, and refuses every command), and said it
    // succeeded
    #[test]
    fn test_no_edit_of_the_root_policy_when_the_root_file_names_another_one() {
        let path = format!("{RAR_CFG_PATH}.names_nothing");
        let dir = format!("{path}.d");
        let missing = format!("{path}.missing.json");
        let _cleanup = defer(|| {
            let path = format!("{RAR_CFG_PATH}.names_nothing");
            let _ = fs::remove_file(&path);
            let _ = fs::remove_dir_all(format!("{path}.d"));
            let _ = fs::remove_file(format!("{path}.missing.json"));
        });
        fs::create_dir_all(&dir).unwrap();
        let version = rootasrole_core::PACKAGE_VERSION.to_string();
        let root_naming = |named: &str| {
            serde_json::json!({
                "version": version,
                "storage": {"method": "json", "settings": {"path": named, "immutable": false}}
            })
            .to_string()
        };
        for (named, expected) in [
            (missing.as_str(), "which is not a policy file"),
            (dir.as_str(), "where chsr loads no policy file"),
        ] {
            fs::write(&path, root_naming(named)).unwrap();
            for command in ["r probe add", "show"] {
                let error = upgrade(&path, command).unwrap_err().to_string();
                assert!(error.contains(expected), "{command}: {error}");
                assert_eq!(fs::read_to_string(&path).unwrap(), root_naming(named));
            }
            // nor converted: a directory is refused anyway
            assert!(upgrade(&path, "convert json target/names_nothing.json").is_err());
            assert!(!std::path::Path::new("target/names_nothing.json").exists());
        }
        // a file that cannot be loaded: chsr upgrade --check tells why
        fs::write(
            format!("{dir}/old.json"),
            r#"{"version":"3.0.0","roles":[]}"#,
        )
        .unwrap();
        fs::write(&path, root_naming(&dir)).unwrap();
        assert!(upgrade(&path, "r probe add").is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), root_naming(&dir));
        // the root file names itself: its policy is the one that dosr reads
        let itself = root_naming(&path);
        fs::write(&path, &itself).unwrap();
        assert!(upgrade(&path, "r probe add").unwrap());
    }

    // a root file without a path: the policy is the data path, here a directory, which convert
    // refuses like a directory that the root file names; it took the first file of it
    #[test]
    fn test_convert_a_policy_directory_at_the_data_path() {
        let path = format!("{RAR_CFG_PATH}.convert_data_dir");
        let dir = format!("{path}.d");
        let _cleanup = defer(|| {
            let path = format!("{RAR_CFG_PATH}.convert_data_dir");
            let _ = fs::remove_file(&path);
            let _ = fs::remove_dir_all(format!("{path}.d"));
            let _ = fs::remove_file(format!("{path}.out.json"));
        });
        fs::create_dir_all(&dir).unwrap();
        let version = rootasrole_core::PACKAGE_VERSION.to_string();
        fs::write(
            &path,
            serde_json::json!({"version": version, "storage": {"method": "json", "settings": {"immutable": false}}}).to_string(),
        )
        .unwrap();
        for name in ["a", "b"] {
            fs::write(
                format!("{dir}/{name}.json"),
                serde_json::json!({"version": version, "roles": [{"name": name}]}).to_string(),
            )
            .unwrap();
        }
        let mut settings =
            FileSettings::write_all(path.as_str(), dir.as_str(), StorageMethod::JSON).unwrap();
        assert_eq!(settings.policy_files().count(), 2);
        let out = format!("{path}.out.json");
        let error = main(&mut settings, ["convert", "json", out.as_str()])
            .call()
            .unwrap_err()
            .to_string();
        assert!(error.contains("directory"), "{error}");
        assert!(!std::path::Path::new(&out).exists());
    }

    #[test]
    fn test_convert() {
        let _ = env_logger::builder()
            .filter_level(log::LevelFilter::Debug)
            .is_test(true)
            .try_init();
        let (mut ctx, _defer) = TestContext::new("convert");

        ctx.assert_command_success(&format!("convert cbor {RAR_CFG_PATH}.convert.bin"));
        ctx.assert_command_success(&format!("convert json {RAR_CFG_PATH}.convert.json.1"));

        assert!(fs::metadata(format!("{RAR_CFG_PATH}.convert.bin")).is_ok());

        ctx.assert_command_success(&format!(
            "convert --from cbor {RAR_CFG_PATH}.convert.bin json {RAR_CFG_PATH}.convert.json"
        ));
        assert!(fs::metadata(format!("{RAR_CFG_PATH}.convert.json")).is_ok());
        assert_eq!(
            normalize_json_object(
                serde_json::from_str::<Value>(
                    &fs::read_to_string(format!("{RAR_CFG_PATH}.convert.json")).unwrap()
                )
                .unwrap()
            ),
            normalize_json_object(
                serde_json::from_str::<Value>(
                    &fs::read_to_string(format!("{RAR_CFG_PATH}.convert.json.1")).unwrap()
                )
                .unwrap()
            )
        );

        ctx.assert_command_success(&format!(
            "convert --reconfigure cbor {RAR_CFG_PATH}.reconfigure.convert.bin"
        ));

        assert_eq!(
            ctx.settings
                .get_root()
                .storage
                .settings
                .as_ref()
                .unwrap()
                .path
                .as_ref()
                .unwrap()
                .to_str()
                .unwrap(),
            format!("{RAR_CFG_PATH}.reconfigure.convert.bin")
        );

        fs::remove_file(format!("{RAR_CFG_PATH}.convert.bin")).unwrap();
        fs::remove_file(format!("{RAR_CFG_PATH}.convert.json")).unwrap();
    }
}
