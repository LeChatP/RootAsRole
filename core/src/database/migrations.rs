//! Migrations of policy documents.
//!
//! They apply to the raw document before it is deserialized: a change of syntax
//! (e.g. environment regexes becoming wildcards) cannot be parsed by the current types.

use std::collections::HashSet;

use log::{debug, info};
use semver::Version;
use serde_json::{Map, Value, json};

use crate::{
    PACKAGE_VERSION,
    database::{
        command::{
            anchored_regex, has_top_level_alternation, regex_arguments, regex_body, split_command,
        },
        migration::{Migration, MigrationError},
    },
    util::{ENV_DELETE_LIST_SLICE, is_valid_env_pattern},
};

/// The default delete list up to 4.0.3.
const DELETE_LIST_4_0_3: &[&str] = &[
    "PS4",
    "SHELLOPTS",
    "PERLLIB",
    "PERL5LIB",
    "PERL5OPT",
    "PYTHONINSPECT",
];

#[allow(clippy::unnecessary_wraps)] // signature of a migration
const fn unchanged(_: &Migration<Value>, _: &mut Value) -> Result<(), MigrationError> {
    Ok(())
}

/// Migrations of policy documents. Every released version needs an edge to the next one,
/// even when its format did not change, otherwise its documents cannot be migrated.
pub const DOCUMENT_MIGRATIONS: &[Migration<Value>] = &[
    Migration {
        from: || Version::new(3, 2, 0),
        to: || Version::new(4, 0, 0),
        up: unchanged,
        down: |_, _| {
            Err(MigrationError::MigrationFailed(
                "the versions before 4.0.0 ignore workdir and umask, and would allow more: write the policy for 4.0.0"
                    .to_string(),
            ))
        },
    },
    Migration {
        from: || Version::new(4, 0, 0),
        to: || Version::new(4, 0, 1),
        up: unchanged,
        down: unchanged,
    },
    Migration {
        from: || Version::new(4, 0, 1),
        to: || Version::new(4, 0, 2),
        up: unchanged,
        down: unchanged,
    },
    Migration {
        from: || Version::new(4, 0, 2),
        to: || Version::new(4, 0, 3),
        up: unchanged,
        down: unchanged,
    },
    Migration {
        from: || Version::new(4, 0, 3),
        to: || Version::new(4, 1, 0),
        up: |_, document| {
            rewrite_env_entries(document, regex_to_wildcard);
            replace_default_delete_list(document, DELETE_LIST_4_0_3, ENV_DELETE_LIST_SLICE);
            keep_delete_mode_levels_strict(document);
            rewrite_path_behaviors(document, path_behavior_4_1_0);
            Ok(())
        },
        down: |_, document| {
            replace_default_delete_list(document, ENV_DELETE_LIST_SLICE, DELETE_LIST_4_0_3);
            rewrite_env_entries(document, wildcard_to_regex);
            rewrite_path_behaviors(document, path_behavior_4_0_3);
            rewrite_commands(document, command_with_no_argument);
            Ok(())
        },
    },
    Migration {
        from: || Version::new(4, 1, 0),
        to: || Version::new(4, 2, 0),
        up: unchanged,
        down: |_, document| {
            remove_options_of_4_2(document);
            remove_groups_from(document);
            rewrite_commands(document, group_top_level_alternation);
            Ok(())
        },
    },
    Migration {
        from: || Version::new(4, 2, 0),
        to: || Version::new(4, 3, 0),
        up: unchanged,
        down: |_, document| {
            long_keys_of_4_2(document);
            Ok(())
        },
    },
    Migration {
        from: || Version::new(4, 3, 0),
        to: || Version::new(4, 3, 1),
        up: unchanged,
        down: unchanged,
    },
    Migration {
        from: || Version::new(4, 3, 1),
        to: || Version::new(4, 3, 2),
        up: unchanged,
        down: unchanged,
    },
    Migration {
        from: || Version::new(4, 3, 2),
        to: || Version::new(4, 3, 3),
        up: unchanged,
        down: unchanged,
    },
];

/// The keys that CBOR writes with one character since 4.3.0, with the names that 4.2.0 reads.
const STORAGE_KEYS: &[(&str, &str)] = &[("m", "method"), ("s", "settings"), ("l", "ldap")];
const STORAGE_SETTINGS_KEYS: &[(&str, &str)] = &[("i", "immutable"), ("p", "path")];
const OPTION_KEYS: &[(&str, &str)] = &[
    ("p", "path"),
    ("e", "env"),
    ("r", "root"),
    ("b", "bounding"),
    ("a", "authentication"),
    ("i", "execinfo"),
    ("w", "workdir"),
    ("t", "timeout"),
    ("k", "password"),
    ("y", "tty"),
    ("u", "umask"),
];
/// The fields of each option, once the option has its name.
const OPTION_FIELD_KEYS: &[(&str, &[(&str, &str)])] = &[
    ("path", &[("d", "default"), ("a", "add"), ("s", "sub")]),
    (
        "env",
        &[
            ("d", "default"),
            ("o", "override_behavior"),
            ("v", "set"),
            ("k", "keep"),
            ("c", "check"),
            ("s", "delete"),
        ],
    ),
    (
        "workdir",
        &[
            ("d", "default"),
            ("f", "fallback"),
            ("a", "add"),
            ("s", "sub"),
        ],
    ),
    (
        "timeout",
        &[("t", "type"), ("d", "duration"), ("m", "max_usage")],
    ),
    ("password", &[("t", "tries"), ("d", "delay")]),
    ("tty", &[("o", "owner")]),
];

/// Gives the keys `short` of `map` their name `long`, unless the name is there too.
fn rename_keys(map: &mut Map<String, Value>, keys: &[(&str, &str)]) {
    for (short, long) in keys {
        if !map.contains_key(*long)
            && let Some(value) = map.remove(*short)
        {
            map.insert((*long).to_string(), value);
        }
    }
}

/// The options of `level`, and the fields of each option, under their names.
fn long_option_keys(level: &mut Map<String, Value>) {
    for key in ["options", "o"] {
        let Some(Value::Object(options)) = level.get_mut(key) else {
            continue;
        };
        rename_keys(options, OPTION_KEYS);
        for (name, keys) in OPTION_FIELD_KEYS {
            if let Some(Value::Object(option)) = options.get_mut(*name) {
                rename_keys(option, keys);
            }
        }
    }
}

/// `{"u": user}` or `{"g": groups}` alone, in the typed form that every 4.x version reads.
fn typed_actor(actor: &mut Value) {
    let Value::Object(map) = actor else {
        return;
    };
    if map.len() != 1 {
        return;
    }
    if let Some(user) = map.remove("u") {
        *actor = json!({"type": "user", "id": user});
    } else if let Some(groups) = map.remove("g") {
        *actor = json!({"type": "group", "groups": groups});
    }
}

/// 4.2.0 reads the storage settings, the options and the actors only under their names, which
/// CBOR writes with one character since 4.3.0. The other short keys are older, and 4.2.0 reads
/// them. The levels are walked one by one: `o` is also the `from` of a setgid selector.
fn long_keys_of_4_2(document: &mut Value) {
    let Value::Object(document) = document else {
        return;
    };
    rename_keys(document, &[("s", "storage")]);
    if let Some(Value::Object(storage)) = document.get_mut("storage") {
        rename_keys(storage, STORAGE_KEYS);
        if let Some(Value::Object(settings)) = storage.get_mut("settings") {
            rename_keys(settings, STORAGE_SETTINGS_KEYS);
        }
    }
    long_option_keys(document);
    for roles in ["roles", "r"] {
        let Some(Value::Array(roles)) = document.get_mut(roles) else {
            continue;
        };
        for role in roles.iter_mut().filter_map(Value::as_object_mut) {
            long_option_keys(role);
            for actors in ["actors", "a"] {
                if let Some(Value::Array(actors)) = role.get_mut(actors) {
                    actors.iter_mut().for_each(typed_actor);
                }
            }
            for tasks in ["tasks", "t"] {
                if let Some(Value::Array(tasks)) = role.get_mut(tasks) {
                    tasks
                        .iter_mut()
                        .filter_map(Value::as_object_mut)
                        .for_each(long_option_keys);
                }
            }
        }
    }
}

/// `LC_.*` -> `LC_*`: the simple regexes used before 4.1.0 become wildcards.
/// Anything else is left unchanged, and rejected with an explicit error when parsed.
fn regex_to_wildcard(entry: &str) -> Option<String> {
    if is_valid_env_pattern(entry) {
        return None;
    }
    let anchored = entry.strip_prefix('^').unwrap_or(entry);
    let anchored = anchored.strip_suffix('$').unwrap_or(anchored);
    let wildcard = anchored.replace(".*", "*");
    is_valid_env_pattern(&wildcard).then_some(wildcard)
}

/// `LC_*` -> `LC_.*`, for versions before 4.1.0.
fn wildcard_to_regex(entry: &str) -> Option<String> {
    entry.contains('*').then(|| entry.replace('*', ".*"))
}

/// Replace the global delete list by `to` when it is exactly the default list `from`,
/// in any order. A list written by the administrator is kept as it is.
fn replace_default_delete_list(document: &mut Value, from: &[&str], to: &[&str]) {
    let Some(Value::Array(delete)) = document.pointer_mut("/options/env/delete") else {
        return;
    };
    let entries: HashSet<&str> = delete.iter().filter_map(Value::as_str).collect();
    if entries.len() == delete.len() && entries == from.iter().copied().collect() {
        info!("Migrating the global env delete list to the default of this version");
        *delete = to
            .iter()
            .map(|entry| Value::String((*entry).to_string()))
            .collect();
    }
}

/// Up to 4.0.3, a level that set its env `default` started from empty lists. Since 4.1.0, the
/// lists that it does not define are inherited: a delete mode level would pass the inherited keep
/// and check lists, so they are written empty to keep it as strict as it was. A keep mode level is
/// not changed, inheriting the delete and check lists only removes or checks more variables.
/// The downgrade does not change anything, an empty list means the same in 4.0.3.
fn keep_delete_mode_levels_strict(document: &mut Value) {
    match document {
        Value::Object(map) => {
            if let Some(Value::Object(env)) = map.get_mut("env")
                && env.get("default").and_then(Value::as_str) == Some("delete")
            {
                for list in ["keep", "check"] {
                    env.entry(list).or_insert_with(|| Value::Array(Vec::new()));
                }
            }
            map.values_mut().for_each(keep_delete_mode_levels_strict);
        }
        Value::Array(values) => values.iter_mut().for_each(keep_delete_mode_levels_strict),
        _ => {}
    }
}

/// Since 4.1.0, the PATH behaviors are written like in chsr: `keep-safe` and `keep-unsafe`.
fn path_behavior_4_1_0(behavior: &str) -> Option<&'static str> {
    match behavior {
        "keepsafe" | "keep_safe" => Some("keep-safe"),
        "keepunsafe" | "keep_unsafe" => Some("keep-unsafe"),
        _ => None,
    }
}

/// Up to 4.0.3, only `keepsafe` and `keepunsafe` are read.
fn path_behavior_4_0_3(behavior: &str) -> Option<&'static str> {
    match behavior {
        "keep-safe" | "keep_safe" => Some("keepsafe"),
        "keep-unsafe" | "keep_unsafe" => Some("keepunsafe"),
        _ => None,
    }
}

/// Rewrite the `default` behavior of every `path` option of the document.
fn rewrite_path_behaviors(document: &mut Value, rewrite: fn(&str) -> Option<&'static str>) {
    match document {
        Value::Object(map) => {
            if let Some(Value::Object(path)) = map.get_mut("path")
                && let Some(Value::String(behavior)) = path.get_mut("default")
                && let Some(rewritten) = rewrite(behavior)
            {
                info!("Migrating path default `{behavior}` to `{rewritten}`");
                *behavior = rewritten.to_string();
            }
            map.values_mut()
                .for_each(|value| rewrite_path_behaviors(value, rewrite));
        }
        Value::Array(values) => values
            .iter_mut()
            .for_each(|value| rewrite_path_behaviors(value, rewrite)),
        _ => {}
    }
}

/// 4.1.0 has neither the `password` nor the `tty` option: they are removed from the options of
/// every level, whatever their key (the CBOR format writes `o`). Without `tty`, 4.1.0 leaves the
/// terminal to the caller, as `"owner": "caller"`.
fn remove_options_of_4_2(document: &mut Value) {
    match document {
        Value::Object(map) => {
            for key in ["options", "o"] {
                // `o` is also the `from` of a setgid selector, a string
                let Some(Value::Object(options)) = map.get_mut(key) else {
                    continue;
                };
                for name in ["password", "tty"] {
                    if options.remove(name).is_some() {
                        info!("Removing the {name} option, unknown before 4.2.0");
                    }
                }
            }
            map.values_mut().for_each(remove_options_of_4_2);
        }
        Value::Array(values) => values.iter_mut().for_each(remove_options_of_4_2),
        _ => {}
    }
}

/// `from` of a `setgid` selector is unknown before 4.2.0, whatever its key (the CBOR format writes
/// `o`). A selector with nothing else than `"default": "none"` is removed with it: 4.1.0 then
/// keeps the groups of the caller, as `from: caller` did, instead of requiring `-g`. 4.1.0 cannot
/// give the groups of the target user, which `from: target` and a task without `setgid` do.
fn remove_groups_from(document: &mut Value) {
    let Value::Object(document) = document else {
        return;
    };
    for roles in ["roles", "r"] {
        let Some(Value::Array(roles)) = document.get_mut(roles) else {
            continue;
        };
        for role in roles {
            for tasks in ["tasks", "t"] {
                let Some(Value::Array(tasks)) = role.get_mut(tasks) else {
                    continue;
                };
                for task in tasks {
                    for cred in ["cred", "credentials", "i"] {
                        if let Some(Value::Object(cred)) = task.get_mut(cred) {
                            remove_cred_groups_from(cred);
                        }
                    }
                }
            }
        }
    }
}

fn remove_cred_groups_from(cred: &mut serde_json::Map<String, Value>) {
    for setgid in ["setgid", "g"] {
        let Some(Value::Object(selector)) = cred.get_mut(setgid) else {
            continue;
        };
        let Some(from) = selector.remove("from").or_else(|| selector.remove("o")) else {
            continue;
        };
        info!("Removing from: {from} of a setgid selector, unknown before 4.2.0");
        let nothing_else = selector.iter().all(|(key, value)| {
            matches!(key.as_str(), "default" | "d") && (value == "none" || value == 0)
        });
        if nothing_else {
            cred.remove(setgid);
        }
    }
}

/// A top-level alternation grouped for 4.1.0, which allows no more than 4.2.0.
///
/// Since 4.2.0, a regular expression on the arguments matches the whole arguments whatever its
/// alternations, where 4.1.0 read `^start|stop$` as `^start` or `stop$`. The upgrade leaves it as
/// written, since it now allows less; the downgrade writes `^(?:start|stop)$`.
fn group_top_level_alternation(command: &str) -> Option<String> {
    let (path, args) = split_command(command)?;
    let regex = regex_arguments(args)?;
    has_top_level_alternation(regex_body(regex))
        .then(|| format!("{path} {}", anchored_regex(regex)))
}

/// Whether a command of the policy is only a path, without arguments.
fn path_only(command: &str) -> bool {
    let command = command.trim();
    !command.is_empty() && !command.contains(char::is_whitespace)
}

/// Since 4.1.0, a command written without arguments allows none; 4.0.3 read it as any arguments.
/// The upgrade leaves it as written, the downgrade writes `^$` after it, which 4.0.3 reads as no
/// argument, so that a downgrade never allows more.
fn command_with_no_argument(command: &str) -> Option<String> {
    path_only(command).then(|| format!("{} ^$", command.trim()))
}

/// Rewrite every command of the tasks of the document, in its lists and in the lists of its
/// selectors, whatever the keys (the CBOR format writes short ones).
fn rewrite_commands(document: &mut Value, rewrite: fn(&str) -> Option<String>) {
    let Value::Object(document) = document else {
        return;
    };
    for roles in ["roles", "r"] {
        let Some(Value::Array(roles)) = document.get_mut(roles) else {
            continue;
        };
        for role in roles {
            for tasks in ["tasks", "t"] {
                let Some(Value::Array(tasks)) = role.get_mut(tasks) else {
                    continue;
                };
                for task in tasks {
                    for commands in ["commands", "cmds", "c"] {
                        match task.get_mut(commands) {
                            Some(Value::Array(list)) => rewrite_command_list(list, rewrite),
                            Some(Value::Object(selector)) => {
                                for list in ["add", "a", "sub", "del", "s"] {
                                    if let Some(Value::Array(list)) = selector.get_mut(list) {
                                        rewrite_command_list(list, rewrite);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

/// Rewrite the commands of a list, the ones of plugins (an object with a `command`) included.
fn rewrite_command_list(list: &mut [Value], rewrite: fn(&str) -> Option<String>) {
    for command in list {
        let command = match command {
            Value::String(command) => command,
            Value::Object(object) => match object.get_mut("command") {
                Some(Value::String(command)) => command,
                _ => continue,
            },
            _ => continue,
        };
        if let Some(rewritten) = rewrite(command) {
            info!("Migrating command `{command}` to `{rewritten}`");
            *command = rewritten;
        }
    }
}

/// Rewrite the keep, check and delete entries of every `env` option of the document.
fn rewrite_env_entries(document: &mut Value, rewrite: fn(&str) -> Option<String>) {
    match document {
        Value::Object(map) => {
            if let Some(Value::Object(env)) = map.get_mut("env") {
                for list in ["keep", "check", "delete"] {
                    let Some(Value::Array(entries)) = env.get_mut(list) else {
                        continue;
                    };
                    for entry in entries {
                        if let Value::String(entry) = entry
                            && let Some(rewritten) = rewrite(entry)
                        {
                            info!("Migrating env {list} entry `{entry}` to `{rewritten}`");
                            *entry = rewritten;
                        }
                    }
                }
            }
            map.values_mut()
                .for_each(|value| rewrite_env_entries(value, rewrite));
        }
        Value::Array(values) => values
            .iter_mut()
            .for_each(|value| rewrite_env_entries(value, rewrite)),
        _ => {}
    }
}

/// What a migration changed in a policy document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentMigration {
    /// The version the document was saved with.
    pub from: Version,
    /// The changed values, as `/json/pointer: old -> new`.
    pub changes: Vec<String>,
}

/// A JSON pointer segment (RFC 6901), with control characters escaped for display.
fn pointer_segment(key: &str) -> String {
    key.replace('~', "~0")
        .replace('/', "~1")
        .escape_debug()
        .to_string()
}

/// Describe the values changed between two versions of a document.
fn describe_changes(before: &Value, after: &Value, pointer: &str, changes: &mut Vec<String>) {
    match (before, after) {
        (Value::Object(before), Value::Object(after)) => {
            for (key, old) in before {
                let pointer = format!("{pointer}/{}", pointer_segment(key));
                match after.get(key) {
                    Some(new) => describe_changes(old, new, &pointer, changes),
                    None => changes.push(format!("{pointer}: {old} removed")),
                }
            }
            for (key, new) in after.iter().filter(|(key, _)| !before.contains_key(*key)) {
                changes.push(format!("{pointer}/{}: {new} added", pointer_segment(key)));
            }
        }
        (Value::Array(before), Value::Array(after)) if before.len() == after.len() => {
            for (index, (old, new)) in before.iter().zip(after).enumerate() {
                describe_changes(old, new, &format!("{pointer}/{index}"), changes);
            }
        }
        _ if before != after => changes.push(format!("{pointer}: {before} -> {after}")),
        _ => {}
    }
}

/// Migrate a raw policy document written by an older version, before it is deserialized: to
/// [`FORMAT_VERSION`], the version that chsr writes.
///
/// A document without a parsable version, or one that the current version reads as it is (see
/// [`reads_as_is`]), is left unchanged, its version included: no migration would change it.
/// Returns what the migration changed, if the document was migrated.
/// # Errors
/// Returns an error if a migration fails or if there is no migration path to the current version.
pub fn migrate_document(document: &mut Value) -> Result<Option<DocumentMigration>, MigrationError> {
    if document_version(document).is_some_and(|version| reads_as_is(&version)) {
        return Ok(None);
    }
    let migration = migrate_document_to(document, &PACKAGE_VERSION)?;
    // the migrations after FORMAT_VERSION change nothing
    if migration.is_some()
        && let Value::Object(map) = document
    {
        map.insert(
            "version".to_string(),
            Value::String(FORMAT_VERSION.to_string()),
        );
    }
    Ok(migration)
}

/// The version of a raw policy document, under its long or its short key.
fn document_version(document: &Value) -> Option<Version> {
    document
        .get("version")
        .or_else(|| document.get("v"))
        .and_then(Value::as_str)
        .and_then(|version| Version::parse(version).ok())
}

/// Migrate a raw policy document to the version `to`, newer or older than its own.
///
/// A document without a parsable version, or already at `to`, is left unchanged. Returns what the
/// migration changed, if the document was migrated.
/// # Errors
/// Returns an error if a migration fails or if there is no migration path to `to`.
pub fn migrate_document_to(
    document: &mut Value,
    to: &Version,
) -> Result<Option<DocumentMigration>, MigrationError> {
    let Some(version) = document_version(document) else {
        return Ok(None);
    };
    if version == *to {
        return Ok(None);
    }
    let before = document.clone();
    if !Migration::migrate_from(&version, to, document, DOCUMENT_MIGRATIONS)? {
        return Ok(None);
    }
    let mut changes = Vec::new();
    describe_changes(&before, document, "", &mut changes);
    if let Value::Object(map) = document {
        debug!("Policy document migrated from {version} to {to}");
        map.remove("v");
        map.insert("version".to_string(), Value::String(to.to_string()));
    }
    Ok(Some(DocumentMigration {
        from: version,
        changes,
    }))
}

/// The version `text`, when chsr can write the policy for it: the current version, or an older
/// one that has a migration path. A newer version knows what its policy means, not this one.
/// # Errors
/// Returns why the policy cannot be written for `text`.
pub fn writable_version(text: &str) -> Result<Version, String> {
    let to = Version::parse(text).map_err(|e| format!("\"{}\": {e}", text.escape_debug()))?;
    if to > PACKAGE_VERSION {
        return Err(format!(
            "{to} is newer than {PACKAGE_VERSION}: only RootAsRole {to} writes its policy"
        ));
    }
    // the down migrations change nothing in an empty document: only the path is checked
    Migration::migrate_from(&PACKAGE_VERSION, &to, &mut Value::Null, DOCUMENT_MIGRATIONS)
        .map_err(|e| e.to_string())?;
    Ok(to)
}

/// The oldest version whose documents the current version reads as they are.
///
/// From it to the current version, every migration leaves the documents unchanged on the way
/// up, and the current version gives them the same meaning, or allows less. A
/// migration that rewrites the documents on the way up raises it to its `to`.
pub const UNCHANGED_SINCE: Version = Version::new(4, 1, 0);

/// The version that chsr writes in a policy file that it saves: the last version whose migration
/// changes the documents, on the way up or down.
///
/// The versions from it to the current one read and write the same documents: chsr does not
/// rewrite a file for the current version alone, and a package of one of these versions reads
/// what a later one wrote, a downgrade among them included. A migration that changes the
/// documents, in either direction, raises it to its `to`.
pub const FORMAT_VERSION: Version = Version::new(4, 3, 0);

/// Why the current version does not read a policy document as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnreadableVersion {
    /// The document has no version.
    Missing,
    /// The version of the document is not a version, escaped for display.
    Invalid(String),
    /// Written before [`UNCHANGED_SINCE`]: the same words meant something else.
    Older(Version),
    /// Written by a newer version, whose meaning this version does not know.
    Newer(Version),
}

impl std::fmt::Display for UnreadableVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(
                f,
                "the policy has no version: write the one that it is written for, like \"version\": \"{PACKAGE_VERSION}\""
            ),
            Self::Invalid(version) => write!(f, "the policy version \"{version}\" is not valid"),
            Self::Older(version) => write!(
                f,
                "the policy was written by RootAsRole {version}, whose words meant something else: upgrade it with chsr upgrade"
            ),
            Self::Newer(version) => write!(
                f,
                "the policy was written by RootAsRole {version}, newer than {PACKAGE_VERSION}: write it for {PACKAGE_VERSION} with chsr upgrade --to {PACKAGE_VERSION} of that version"
            ),
        }
    }
}

impl std::error::Error for UnreadableVersion {}

/// Whether the current version reads a policy document of `version` as it is, without a
/// migration.
///
/// These versions go from [`UNCHANGED_SINCE`] to the current version. dosr reads the documents
/// as they are, so that it refuses the other ones instead of giving them another meaning.
/// # Errors
/// Returns why the document is not read as it is.
pub fn read_as_is(version: Option<&str>) -> Result<(), UnreadableVersion> {
    let text = version.ok_or(UnreadableVersion::Missing)?;
    let mut version = Version::parse(text)
        .map_err(|_| UnreadableVersion::Invalid(text.escape_debug().to_string()))?;
    // the build metadata does not change the format
    version.build = semver::BuildMetadata::EMPTY;
    if reads_as_is(&version) {
        Ok(())
    } else if version < UNCHANGED_SINCE {
        Err(UnreadableVersion::Older(version))
    } else {
        Err(UnreadableVersion::Newer(version))
    }
}

/// Whether the current version reads a document of `version` as it is: from [`UNCHANGED_SINCE`]
/// to the current version. dosr reads it, and chsr does not rewrite it, as it is.
#[must_use]
pub fn reads_as_is(version: &Version) -> bool {
    let mut version = version.clone();
    // the build metadata does not change the format
    version.build = semver::BuildMetadata::EMPTY;
    UNCHANGED_SINCE <= version && version <= PACKAGE_VERSION
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::database::{structs::SPolicy, versionning::Versioning};

    #[test]
    fn test_regex_to_wildcard() {
        assert_eq!(regex_to_wildcard("LC_.*").as_deref(), Some("LC_*"));
        assert_eq!(
            regex_to_wildcard("^XDG_.*_DIR$").as_deref(),
            Some("XDG_*_DIR")
        );
        assert_eq!(regex_to_wildcard(".*").as_deref(), Some("*"));
        // already valid
        assert_eq!(regex_to_wildcard("HOME"), None);
        assert_eq!(regex_to_wildcard("LC_*"), None);
        // not convertible: kept, then rejected when parsed
        assert_eq!(regex_to_wildcard("PS[1-4]"), None);
        assert_eq!(regex_to_wildcard("A|B"), None);
    }

    #[test]
    fn test_migrate_document_from_4_0_0() {
        let mut document = json!({
            "version": "4.0.0",
            "options": {"env": {"check": ["LC_.*", "TZ"], "keep": ["^HOME$"], "set": {"A": "LC_.*"}}},
            "roles": [{
                "name": "r1",
                "tasks": [{"name": "t1", "options": {"env": {"delete": ["XDG_.*_DIR"]}}}]
            }]
        });
        let migration = migrate_document(&mut document).unwrap().unwrap();
        assert_eq!(migration.from, Version::new(4, 0, 0));
        assert_eq!(
            migration.changes,
            [
                r#"/options/env/check/0: "LC_.*" -> "LC_*""#,
                r#"/options/env/keep/0: "^HOME$" -> "HOME""#,
                r#"/roles/0/tasks/0/options/env/delete/0: "XDG_.*_DIR" -> "XDG_*_DIR""#,
            ]
        );
        // written for the format, which the current version reads
        assert_eq!(document["version"], FORMAT_VERSION.to_string());
        assert_eq!(document["options"]["env"]["check"], json!(["LC_*", "TZ"]));
        assert_eq!(document["options"]["env"]["keep"], json!(["HOME"]));
        // values of the set list are not patterns
        assert_eq!(document["options"]["env"]["set"]["A"], "LC_.*");
        assert_eq!(
            document["roles"][0]["tasks"][0]["options"]["env"]["delete"],
            json!(["XDG_*_DIR"])
        );
        // the migrated document is valid for the current version
        serde_json::from_value::<Versioning<SPolicy>>(document).unwrap();
    }

    /// The policy that the package 4.0.0 of Debian and Ubuntu installs, the file of 3.2.0.
    fn package_policy_of_4_0_0() -> Value {
        json!({
            "version": "3.2.0",
            "storage": {"method": "json", "settings": {"immutable": true, "path": "/etc/security/rootasrole.json"}},
            "options": {
                "timeout": {"type": "ppid", "duration": "00:05:00"},
                "path": {
                    "default": "delete",
                    "add": ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/snap/bin"]
                },
                "env": {
                    "default": "delete",
                    "override_behavior": false,
                    "keep": [
                        "HOME", "USER", "LOGNAME", "COLORS", "DISPLAY", "HOSTNAME", "KRB5CCNAME", "LS_COLORS",
                        "PS1", "PS2", "XAUTHORY", "XAUTHORIZATION", "XDG_CURRENT_DESKTOP"
                    ],
                    "check": ["COLORTERM", "LANG", "LANGUAGE", "LC_.*", "LINGUAS", "TERM", "TZ"],
                    "delete": ["PS4", "SHELLOPTS", "PERLLIB", "PERL5LIB", "PERL5OPT", "PYTHONINSPECT"],
                    "set": {}
                },
                "authentication": "perform",
                "root": "user",
                "bounding": "strict"
            },
            "roles": [{
                "name": "r_root",
                "actors": [{"type": "user", "name": "alice"}, {"type": "user", "name": "root"}],
                "tasks": [{
                    "name": "t_root",
                    "purpose": "access to every commands",
                    "cred": {
                        "setuid": {"fallback": "root", "default": "all"},
                        "setgid": {"fallback": "root", "default": "all"},
                        "capabilities": {"default": "all", "sub": ["CAP_LINUX_IMMUTABLE"]}
                    },
                    "commands": "all",
                    "options": {"env": {"override_behavior": true}}
                }, {
                    "name": "t_chsr",
                    "purpose": "Configure RootAsRole",
                    "cred": {"setuid": "root", "setgid": "root", "capabilities": ["CAP_LINUX_IMMUTABLE"]},
                    "commands": ["/usr/bin/chsr ^.*$"]
                }]
            }]
        })
    }

    // the package 4.0.0 installs a policy marked 3.2.0, which had no migration path: after an
    // upgrade of the package, dosr refused every command
    #[test]
    fn test_migrate_the_package_policy_of_4_0_0() {
        let mut document = package_policy_of_4_0_0();
        let migration = migrate_document(&mut document).unwrap().unwrap();
        assert_eq!(migration.from, Version::new(3, 2, 0));
        assert!(
            migration
                .changes
                .contains(&r#"/options/env/check/3: "LC_.*" -> "LC_*""#.to_string()),
            "{:?}",
            migration.changes
        );
        assert_eq!(document["version"], FORMAT_VERSION.to_string());
        assert_eq!(
            document["options"]["env"]["delete"],
            json!(ENV_DELETE_LIST_SLICE)
        );
        // dosr 4.0.0 read this file like one of its own version: it keeps that meaning
        let mut same = package_policy_of_4_0_0();
        same["version"] = json!("4.0.0");
        let of_4_0_0 = migrate_document(&mut same).unwrap().unwrap();
        assert_eq!(document, same);
        assert_eq!(migration.changes, of_4_0_0.changes);
        // the migrated document is valid for the current version
        serde_json::from_value::<Versioning<SPolicy>>(document).unwrap();
    }

    // 3.2.0 ignores the options that came after it: a task limited to a directory would run
    // anywhere
    #[test]
    fn test_no_policy_is_written_for_3_2_0() {
        let to = Version::new(3, 2, 0);
        for version in ["3.2.0", "3.1.0"] {
            let error = writable_version(version).unwrap_err();
            assert!(
                error.contains("before 4.0.0 ignore workdir"),
                "{version}: {error}"
            );
        }
        let mut document = json!({
            "version": PACKAGE_VERSION.to_string(),
            "roles": [{"name": "r", "tasks": [{"name": "t", "options": {"workdir": "/srv"}}]}]
        });
        assert!(matches!(
            migrate_document_to(&mut document, &to),
            Err(MigrationError::MigrationFailed(_))
        ));
        // enough to go back to the package 4.0.0
        assert!(writable_version("4.0.0").is_ok());
    }

    #[test]
    fn test_migrate_document_keeps_invalid_entries_for_an_explicit_error() {
        let mut document = json!({
            "version": "4.0.3",
            "options": {"env": {"keep": ["PS[1-4]"]}},
            "roles": []
        });
        let migration = migrate_document(&mut document).unwrap().unwrap();
        assert!(migration.changes.is_empty());
        assert_eq!(document["options"]["env"]["keep"], json!(["PS[1-4]"]));
        let error = serde_json::from_value::<Versioning<SPolicy>>(document)
            .expect_err("an invalid entry must be an error")
            .to_string();
        assert!(error.contains("PS[1-4]"), "{error}");
    }

    #[test]
    fn test_migrate_document_current_or_unknown_version() {
        let mut document = json!({"version": PACKAGE_VERSION.to_string(), "options": {"env": {"keep": ["LC_.*"]}}});
        assert_eq!(migrate_document(&mut document).unwrap(), None);
        assert_eq!(document["options"]["env"]["keep"], json!(["LC_.*"]));
        let mut document = json!({"options": {}});
        assert_eq!(migrate_document(&mut document).unwrap(), None);
        let mut document = json!({"version": "3.0.0"});
        assert!(matches!(
            migrate_document(&mut document),
            Err(MigrationError::NoMigrationPath(_, _))
        ));
    }

    #[test]
    fn test_read_as_is() {
        let current = PACKAGE_VERSION.to_string();
        for version in ["4.1.0", current.as_str(), &format!("{current}+debian")] {
            assert_eq!(read_as_is(Some(version)), Ok(()), "{version}");
        }
        assert_eq!(read_as_is(None), Err(UnreadableVersion::Missing));
        // what to write, for a policy written by hand
        assert!(
            UnreadableVersion::Missing
                .to_string()
                .ends_with(&format!(r#""version": "{PACKAGE_VERSION}""#))
        );
        assert_eq!(
            read_as_is(Some("4.1\n")),
            Err(UnreadableVersion::Invalid("4.1\\n".into()))
        );
        for version in ["3.2.0", "4.0.0", "4.0.3", "4.1.0-rc.1"] {
            assert_eq!(
                read_as_is(Some(version)),
                Err(UnreadableVersion::Older(Version::parse(version).unwrap())),
                "{version}"
            );
        }
        let newer = Version::new(PACKAGE_VERSION.major, PACKAGE_VERSION.minor + 1, 0);
        assert_eq!(
            read_as_is(Some(&newer.to_string())),
            Err(UnreadableVersion::Newer(newer))
        );
    }

    // the documents that dosr reads as they are, from UNCHANGED_SINCE, are the ones that no
    // migration rewrites on the way up: a migration that rewrites a document must raise it
    #[test]
    fn test_no_migration_rewrites_a_document_since_unchanged_since() {
        // every rewrite of the migrations up to now
        let document = json!({
            "options": {"env": {"check": ["LC_.*"], "delete": DELETE_LIST_4_0_3}, "path": {"default": "keepsafe"}},
            "roles": [{
                "name": "r",
                "tasks": [{
                    "name": "t",
                    "options": {"env": {"default": "delete"}},
                    "commands": ["/usr/bin/systemctl ^start|stop$"]
                }]
            }]
        });
        for migration in DOCUMENT_MIGRATIONS {
            let mut migrated = document.clone();
            (migration.up)(migration, &mut migrated).unwrap();
            if migration.from() >= UNCHANGED_SINCE {
                assert_eq!(
                    migrated,
                    document,
                    "the migration from {} to {} rewrites the document: raise UNCHANGED_SINCE",
                    migration.from(),
                    migration.to()
                );
            } else if migration.to() == UNCHANGED_SINCE {
                assert_ne!(migrated, document, "the document covers the rewrites");
            }
        }
    }

    #[test]
    fn test_migrate_default_delete_list() {
        let new_default = json!(ENV_DELETE_LIST_SLICE);
        // the global list is the 4.0.3 default, in any order
        let mut document = json!({
            "version": "4.0.3",
            "options": {"env": {"delete": ["PYTHONINSPECT", "PS4", "SHELLOPTS", "PERLLIB", "PERL5LIB", "PERL5OPT"]}},
            "roles": [{"name": "r1", "options": {"env": {"delete": DELETE_LIST_4_0_3}}}]
        });
        migrate_document(&mut document).unwrap();
        assert_eq!(document["options"]["env"]["delete"], new_default);
        // only the global list is replaced
        assert_eq!(
            document["roles"][0]["options"]["env"]["delete"],
            json!(DELETE_LIST_4_0_3)
        );
        // a list written by the administrator is kept
        let mut document = json!({
            "version": "4.0.3",
            "options": {"env": {"delete": ["PS4", "SHELLOPTS", "PERLLIB", "PERL5LIB", "PERL5OPT", "PYTHONINSPECT", "FOO"]}},
            "roles": []
        });
        migrate_document(&mut document).unwrap();
        assert_eq!(
            document["options"]["env"]["delete"]
                .as_array()
                .unwrap()
                .len(),
            7
        );
        // the downgrade restores the 4.0.3 default
        let mut document = json!({"options": {"env": {"delete": new_default}}});
        Migration::migrate_from(
            &PACKAGE_VERSION,
            &Version::new(4, 0, 3),
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(
            document["options"]["env"]["delete"],
            json!(DELETE_LIST_4_0_3)
        );
    }

    #[test]
    fn test_describe_changes() {
        let mut changes = Vec::new();
        describe_changes(
            &json!({"a": 1, "b": [1, 2], "c": {"d/e": "x"}}),
            &json!({"a": 1, "b": [1], "c": {"d/e": "\u{1b}"}, "f": true}),
            "",
            &mut changes,
        );
        assert_eq!(
            changes,
            [
                "/b: [1,2] -> [1]",
                r#"/c/d~1e: "x" -> "\u001b""#,
                "/f: true added",
            ]
        );
    }

    #[test]
    fn test_migrate_keeps_delete_mode_levels_strict() {
        let mut document = json!({
            "version": "4.0.3",
            "options": {"env": {"default": "delete", "keep": ["HOME"]}},
            "roles": [{"name": "r1", "tasks": [
                {"name": "t1", "options": {"env": {"default": "delete"}}},
                {"name": "t2", "options": {"env": {"default": "keep"}}},
                {"name": "t3", "options": {"env": {"keep": ["FOO"]}}}
            ]}]
        });
        let migration = migrate_document(&mut document).unwrap().unwrap();
        assert_eq!(document["options"]["env"]["keep"], json!(["HOME"]));
        assert_eq!(document["options"]["env"]["check"], json!([]));
        let tasks = &document["roles"][0]["tasks"];
        assert_eq!(
            tasks[0]["options"]["env"],
            json!({"default": "delete", "keep": [], "check": []})
        );
        // keep mode and inheriting levels are not changed
        assert_eq!(tasks[1]["options"]["env"], json!({"default": "keep"}));
        assert_eq!(tasks[2]["options"]["env"], json!({"keep": ["FOO"]}));
        // chsr upgrade shows the lists it adds
        assert!(
            migration
                .changes
                .contains(&"/roles/0/tasks/0/options/env/keep: [] added".to_string())
        );
    }

    #[test]
    fn test_downgrade_to_4_0_3() {
        let mut document = json!({"options": {"env": {"keep": ["LC_*", "HOME"]}}});
        Migration::migrate_from(
            &PACKAGE_VERSION,
            &Version::new(4, 0, 3),
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(document["options"]["env"]["keep"], json!(["LC_.*", "HOME"]));
    }

    #[test]
    fn test_commands_without_arguments_up_and_down() {
        // the upgrade leaves them as written: since 4.1.0 they allow no argument
        let commands = json!(["/usr/bin/id", "**", "/usr/bin/ls ^.*$"]);
        let mut document = json!({"roles": [{"tasks": [{"commands": commands}]}]});
        Migration::migrate_from(
            &Version::new(4, 0, 3),
            &PACKAGE_VERSION,
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(document["roles"][0]["tasks"][0]["commands"], commands);

        // the downgrade writes ^$: 4.0.3 would read them as any arguments
        let mut document = json!({
            "roles": [{"tasks": [
                {"commands": ["/usr/bin/id", "/usr/bin/ls -l", "/usr/bin/ls ^.*$"]},
                {"commands": {"default": "none", "add": ["/usr/bin/cat"], "del": ["/usr/bin/rm"]}},
                {"commands": [{"command": "/usr/bin/ls", "sha256": "00"}]},
                {"commands": "all"}
            ]}]
        });
        Migration::migrate_from(
            &PACKAGE_VERSION,
            &Version::new(4, 0, 3),
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        let tasks = &document["roles"][0]["tasks"];
        assert_eq!(
            tasks[0]["commands"],
            json!(["/usr/bin/id ^$", "/usr/bin/ls -l", "/usr/bin/ls ^.*$"])
        );
        assert_eq!(
            tasks[1]["commands"],
            json!({"default": "none", "add": ["/usr/bin/cat ^$"], "del": ["/usr/bin/rm ^$"]})
        );
        assert_eq!(tasks[2]["commands"][0]["command"], "/usr/bin/ls ^$");
        assert_eq!(tasks[3]["commands"], "all");

        // the short keys of the CBOR format
        let mut document = json!({"r": [{"t": [{"c": ["/usr/bin/id"]}]}]});
        Migration::migrate_from(
            &PACKAGE_VERSION,
            &Version::new(4, 0, 3),
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(document["r"][0]["t"][0]["c"], json!(["/usr/bin/id ^$"]));
    }

    #[test]
    fn test_password_option_up_and_down() {
        let mut document = json!({
            "options": {"password": {"tries": 5}, "timeout": {"type": "tty"}},
            "roles": [{
                "name": "r",
                "options": {"password": {"delay": "00:00:01"}},
                "tasks": [{"name": "t", "options": {"password": {"tries": 1}}}]
            }]
        });
        let before = document.clone();
        Migration::migrate_from(
            &Version::new(4, 1, 0),
            &PACKAGE_VERSION,
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(document, before, "the upgrade keeps the option");

        Migration::migrate_from(
            &PACKAGE_VERSION,
            &Version::new(4, 1, 0),
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(document["options"], json!({"timeout": {"type": "tty"}}));
        assert_eq!(document["roles"][0]["options"], json!({}));
        assert_eq!(document["roles"][0]["tasks"][0]["options"], json!({}));
    }

    #[test]
    fn test_tty_option_up_and_down() {
        let mut document = json!({
            "options": {"tty": {"owner": "target"}, "timeout": {"type": "tty"}},
            "roles": [{
                "name": "r",
                "options": {"tty": {"owner": "caller"}},
                "tasks": [{"name": "t", "options": {"tty": {"owner": "target"}, "umask": "022"}}]
            }]
        });
        let before = document.clone();
        Migration::migrate_from(
            &Version::new(4, 1, 0),
            &PACKAGE_VERSION,
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(document, before, "the upgrade keeps the option");

        // 4.1.0 always leaves the terminal to the caller
        Migration::migrate_from(
            &PACKAGE_VERSION,
            &Version::new(4, 1, 0),
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(document["options"], json!({"timeout": {"type": "tty"}}));
        assert_eq!(document["roles"][0]["options"], json!({}));
        assert_eq!(
            document["roles"][0]["tasks"][0]["options"],
            json!({"umask": "022"})
        );
    }

    // the CBOR format writes `o` for the options of the policy, of a role and of a task, and for
    // the `from` of a setgid selector: the downgrade kept the options of 4.2 in a CBOR policy
    #[test]
    fn test_options_of_4_2_are_removed_down_with_the_short_keys() {
        let mut document = json!({
            "o": {"password": {"tries": 5}, "umask": "022"},
            "r": [{
                "n": "r",
                "o": {"tty": {"owner": "target"}},
                "t": [{"n": "t", "o": {"password": {"tries": 1}}, "i": {"g": {"d": "none", "a": ["adm"], "o": "caller"}}}]
            }]
        });
        Migration::migrate_from(
            &PACKAGE_VERSION,
            &Version::new(4, 1, 0),
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(document["o"], json!({"umask": "022"}));
        assert_eq!(document["r"][0]["o"], json!({}));
        assert_eq!(document["r"][0]["t"][0]["o"], json!({}));
        assert_eq!(
            document["r"][0]["t"][0]["i"],
            json!({"g": {"d": "none", "a": ["adm"]}})
        );
    }

    #[test]
    fn test_migrate_document_to_an_older_version() {
        let mut document = json!({
            "version": PACKAGE_VERSION.to_string(),
            "options": {"password": {"tries": 5}},
            "roles": []
        });
        let migration = migrate_document_to(&mut document, &Version::new(4, 1, 0))
            .unwrap()
            .unwrap();
        assert_eq!(migration.from, PACKAGE_VERSION);
        // the version is not one of the changes, like on the way up
        assert_eq!(
            migration.changes,
            [r#"/options/password: {"tries":5} removed"#]
        );
        assert_eq!(document["version"], "4.1.0");
        // already there
        assert_eq!(
            migrate_document_to(&mut document, &Version::new(4, 1, 0)).unwrap(),
            None
        );
    }

    #[test]
    fn test_writable_version() {
        assert_eq!(writable_version("4.1.0"), Ok(Version::new(4, 1, 0)));
        assert_eq!(writable_version("4.0.0"), Ok(Version::new(4, 0, 0)));
        assert_eq!(
            writable_version(&PACKAGE_VERSION.to_string()),
            Ok(PACKAGE_VERSION)
        );
        let newer = Version::new(PACKAGE_VERSION.major + 1, 0, 0);
        assert!(writable_version(&newer.to_string()).is_err());
        // no migration path, from the version where it stops
        for version in ["3.3.0", "4.1.0-rc.1", "4.1.5"] {
            let error = writable_version(version).unwrap_err();
            assert!(
                error.starts_with("No migration path found from ")
                    && error.ends_with(&format!(" to {version}")),
                "{error}"
            );
        }
        assert!(writable_version("4.1").is_err());
        assert!(
            writable_version("\u{1b}[2J")
                .unwrap_err()
                .contains("\\u{1b}")
        );
    }

    #[test]
    fn test_groups_from_is_removed_down() {
        let task = |cred: Value| json!({"name": "t", "cred": cred});
        let mut document = json!({
            "roles": [{
                "name": "r",
                "tasks": [
                    task(json!({"setuid": "nobody", "setgid": {"from": "caller"}})),
                    task(json!({"setgid": {"default": "none", "add": [["adm"]], "from": "caller"}})),
                    task(json!({"setgid": {"default": "all", "from": "target"}})),
                    task(json!({"setgid": {"default": "none", "fallback": ["adm"], "from": "target"}})),
                    task(json!({"setgid": "adm"}))
                ]
            }, {
                // the short keys of the CBOR format
                "name": "c",
                "t": [{"name": "t", "i": {"g": {"d": 0, "o": "caller"}}}]
            }]
        });
        let before = document.clone();
        Migration::migrate_from(
            &Version::new(4, 1, 0),
            &PACKAGE_VERSION,
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(document, before, "the upgrade writes no from");

        Migration::migrate_from(
            &PACKAGE_VERSION,
            &Version::new(4, 1, 0),
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        let creds: Vec<&Value> = document["roles"][0]["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|task| &task["cred"])
            .collect();
        // nothing else than from: no setgid, 4.1.0 keeps the groups of the caller
        assert_eq!(creds[0], &json!({"setuid": "nobody"}));
        assert_eq!(
            creds[1],
            &json!({"setgid": {"default": "none", "add": [["adm"]]}})
        );
        assert_eq!(creds[2], &json!({"setgid": {"default": "all"}}));
        assert_eq!(
            creds[3],
            &json!({"setgid": {"default": "none", "fallback": ["adm"]}})
        );
        assert_eq!(creds[4], &json!({"setgid": "adm"}));
        assert_eq!(document["roles"][1]["t"][0]["i"], json!({}));
    }

    #[test]
    fn test_top_level_alternation_is_grouped_down() {
        let mut document = json!({
            "roles": [{
                "name": "r",
                "tasks": [{
                    "name": "t",
                    "commands": [
                        "/usr/bin/systemctl ^start|stop$",
                        "/usr/bin/systemctl '^start|restart$'",
                        "/usr/bin/systemctl ^(start|stop) caddy$",
                        "/usr/bin/tail ^-n [0-9]+$",
                        "/usr/bin/apt update"
                    ]
                }, {
                    "name": "selector",
                    "commands": {"default": "none", "del": ["/usr/bin/kill ^-9|-KILL$"]}
                }]
            }, {
                // the short keys of the CBOR format
                "name": "c",
                "t": [{"name": "t", "c": ["/usr/bin/systemctl ^a|b$"]}]
            }]
        });
        let before = document.clone();
        Migration::migrate_from(
            &Version::new(4, 1, 0),
            &PACKAGE_VERSION,
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(
            document, before,
            "the upgrade leaves the commands as written"
        );

        Migration::migrate_from(
            &PACKAGE_VERSION,
            &Version::new(4, 1, 0),
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(
            document["roles"][0]["tasks"][0]["commands"],
            json!([
                "/usr/bin/systemctl ^(?:start|stop)$",
                "/usr/bin/systemctl ^(?:start|restart)$",
                "/usr/bin/systemctl ^(start|stop) caddy$",
                "/usr/bin/tail ^-n [0-9]+$",
                "/usr/bin/apt update"
            ])
        );
        assert_eq!(
            document["roles"][0]["tasks"][1]["commands"]["del"],
            json!(["/usr/bin/kill ^(?:-9|-KILL)$"])
        );
        assert_eq!(
            document["roles"][1]["t"][0]["c"],
            json!(["/usr/bin/systemctl ^(?:a|b)$"])
        );
    }

    #[test]
    fn test_4_1_0_documents_up_and_down() {
        let original = json!({
            "version": "4.1.0",
            "options": {"env": {"default": "delete", "check": ["LC_*"]}, "path": {"default": "keep-safe"}},
            "roles": [{"name": "r", "tasks": [{"name": "t", "commands": ["/usr/bin/ls ^.*$"]}]}]
        });
        // the current version reads it as it is: chsr does not rewrite it
        let mut document = original.clone();
        assert_eq!(migrate_document(&mut document).unwrap(), None);
        assert_eq!(document, original);
        let migration = migrate_document_to(&mut document, &PACKAGE_VERSION)
            .unwrap()
            .unwrap();
        assert_eq!(migration.from, Version::new(4, 1, 0));
        assert_eq!(document["version"], PACKAGE_VERSION.to_string());
        let mut unchanged = original.clone();
        unchanged["version"] = document["version"].clone();
        assert_eq!(
            document, unchanged,
            "4.1.0 to 4.2.0 changes nothing but the version"
        );

        Migration::migrate_from(
            &PACKAGE_VERSION,
            &Version::new(4, 1, 0),
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(document["version"], PACKAGE_VERSION.to_string());
        document["version"] = original["version"].clone();
        assert_eq!(document, original);
    }

    #[test]
    fn test_4_2_0_documents_up_and_down() {
        let original = json!({
            "version": "4.2.0",
            "options": {"password": {"tries": 2}, "tty": {"owner": "target"}},
            "roles": [{"name": "r", "tasks": [{"name": "t", "cred": {"setgid": {"from": "caller"}}, "commands": ["/usr/bin/ls ^a|b$"]}]}]
        });
        // the current version reads it as it is: chsr does not rewrite it
        let mut document = original.clone();
        assert_eq!(migrate_document(&mut document).unwrap(), None);
        assert_eq!(document, original);
        let migration = migrate_document_to(&mut document, &PACKAGE_VERSION)
            .unwrap()
            .unwrap();
        assert_eq!(migration.from, Version::new(4, 2, 0));
        assert_eq!(document["version"], PACKAGE_VERSION.to_string());
        let mut unchanged = original.clone();
        unchanged["version"] = document["version"].clone();
        assert_eq!(
            document, unchanged,
            "4.2.0 to 4.3.0 changes nothing but the version"
        );

        Migration::migrate_from(
            &PACKAGE_VERSION,
            &Version::new(4, 2, 0),
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        document["version"] = original["version"].clone();
        assert_eq!(document, original);
    }

    // the versions from FORMAT_VERSION to the current one read and write the same documents: a
    // document of one of them is not migrated, and goes from one to another unchanged
    #[test]
    fn test_format_version() {
        assert!(UNCHANGED_SINCE <= FORMAT_VERSION && FORMAT_VERSION <= PACKAGE_VERSION);
        let original = json!({
            "version": FORMAT_VERSION.to_string(),
            "o": {"e": {"d": "delete", "k": ["HOME"]}},
            "options": {"password": {"tries": 2}, "tty": {"owner": "target"}, "path": {"default": "keep-safe"}},
            "roles": [{"name": "r", "tasks": [{"name": "t", "cred": {"setgid": {"from": "caller"}}, "commands": ["/usr/bin/ls ^a|b$", "/usr/bin/cat"]}]}]
        });
        for version in [FORMAT_VERSION, PACKAGE_VERSION] {
            let mut document = original.clone();
            document["version"] = json!(version.to_string());
            let read = document.clone();
            assert_eq!(migrate_document(&mut document).unwrap(), None, "{version}");
            assert_eq!(document, read, "{version}");
        }
        let mut document = original.clone();
        migrate_document_to(&mut document, &PACKAGE_VERSION).unwrap();
        migrate_document_to(&mut document, &FORMAT_VERSION).unwrap();
        assert_eq!(document, original);
        // the data that chsr creates or saves is written for it
        assert_eq!(Versioning::new(()).version, FORMAT_VERSION);
    }

    #[test]
    fn test_4_3_0_short_keys_written_for_4_2_0() {
        // what chsr writes in CBOR, then chsr upgrade --to 4.2.0
        let policy: SPolicy = serde_json::from_value(json!({
            "options": {
                "path": {"default": "delete", "add": ["/usr/bin"], "sub": ["/tmp"]},
                "env": {"default": "delete", "override_behavior": false, "set": {"s": "v"}, "keep": ["HOME"], "check": ["TZ"], "delete": ["LD_*"]},
                "root": "user", "bounding": "strict", "authentication": "perform", "execinfo": "hide",
                "workdir": {"default": "none", "fallback": "/", "add": ["/home"], "sub": ["/root"]},
                "timeout": {"type": "tty", "duration": "00:05:00", "max_usage": 1},
                "password": {"tries": 3, "delay": "00:00:02"}, "tty": {"owner": "target"}, "umask": "022"
            },
            "roles": [{
                "name": "r",
                "options": {"workdir": "/srv"},
                "actors": [{"type": "user", "id": "alice"}, {"type": "group", "groups": ["adm", "wheel"]}],
                "tasks": [{"name": "t", "options": {"env": {"keep": ["A"]}}, "cred": {"setgid": {"from": "caller"}}, "commands": ["/usr/bin/ls"]}]
            }]
        }))
        .unwrap();
        let cbor = cbor4ii::serde::to_vec(Vec::new(), &Versioning::new(policy.clone())).unwrap();
        let mut document: Value = cbor4ii::serde::from_slice(&cbor).unwrap();
        assert_eq!(document["o"]["e"]["s"], json!(["LD_*"]), "{document}");
        migrate_document_to(&mut document, &Version::new(4, 2, 0))
            .unwrap()
            .unwrap();
        assert_eq!(
            document,
            json!({
                "version": "4.2.0",
                "o": {
                    "path": {"default": "delete", "add": ["/usr/bin"], "sub": ["/tmp"]},
                    "env": {"default": "delete", "override_behavior": false, "set": {"s": "v"}, "keep": ["HOME"], "check": ["TZ"], "delete": ["LD_*"]},
                    "root": "user", "bounding": "strict", "authentication": "perform", "execinfo": "hide",
                    "workdir": {"default": "none", "fallback": "/", "add": ["/home"], "sub": ["/root"]},
                    "timeout": {"type": "tty", "duration": "00:05:00", "max_usage": 1},
                    "password": {"tries": 3, "delay": "00:00:02"}, "tty": {"owner": "target"}, "umask": "022"
                },
                "r": [{
                    "n": "r",
                    "o": {"workdir": "/srv"},
                    "a": [{"type": "user", "id": "alice"}, {"type": "group", "groups": ["adm", "wheel"]}],
                    "t": [{
                        "n": "t",
                        "o": {"env": {"keep": ["A"]}},
                        "i": {"g": {"d": crate::database::structs::SetBehavior::None as u32, "o": "caller"}},
                        "c": ["/usr/bin/ls"]
                    }]
                }]
            })
        );
        let read: Versioning<SPolicy> = serde_json::from_value(document).unwrap();
        assert_eq!(read.data, policy);

        let root = crate::file::RootSettings::builder()
            .storage(
                crate::SettingsContent::builder()
                    .method(crate::util::StorageMethod::CBOR)
                    .settings(
                        crate::RemoteStorageSettings::builder()
                            .not_immutable()
                            .path("/etc/security/rootasrole.d")
                            .build(),
                    )
                    .build(),
            )
            .build();
        let cbor = cbor4ii::serde::to_vec(Vec::new(), &Versioning::new(root)).unwrap();
        let mut document: Value = cbor4ii::serde::from_slice(&cbor).unwrap();
        migrate_document_to(&mut document, &Version::new(4, 2, 0))
            .unwrap()
            .unwrap();
        assert_eq!(
            document,
            json!({
                "version": "4.2.0",
                "storage": {"method": "cbor", "settings": {"immutable": false, "path": "/etc/security/rootasrole.d"}}
            })
        );
    }

    #[test]
    fn test_path_behaviors_up_and_down() {
        let mut document = json!({
            "options": {"path": {"default": "keepsafe"}},
            "roles": [{"options": {"path": {"default": "keep_unsafe"}}, "tasks": [
                {"options": {"path": {"default": "delete"}}}
            ]}]
        });
        Migration::migrate_from(
            &Version::new(4, 0, 3),
            &PACKAGE_VERSION,
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(document["options"]["path"]["default"], "keep-safe");
        assert_eq!(
            document["roles"][0]["options"]["path"]["default"],
            "keep-unsafe"
        );
        assert_eq!(
            document["roles"][0]["tasks"][0]["options"]["path"]["default"],
            "delete"
        );
        Migration::migrate_from(
            &PACKAGE_VERSION,
            &Version::new(4, 0, 3),
            &mut document,
            DOCUMENT_MIGRATIONS,
        )
        .unwrap();
        assert_eq!(document["options"]["path"]["default"], "keepsafe");
        assert_eq!(
            document["roles"][0]["options"]["path"]["default"],
            "keepunsafe"
        );
    }
}
