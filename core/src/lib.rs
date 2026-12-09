// Let's define a serde configuration struct to define the database type and connection string
// example in json:
// {
//     "storage_method": "sqlite", // storage method is where roles and permissions are stored
//     "storage_settings": {
//       "path": "/path/to/sqlite.db"
//       "host": "localhost",
//       "port": 5432,
//       "auth": {
//         "user": "user",
//         "password": "password",
//         "client_ssl": {
//           "ca_cert": "/path/to/ca_cert",
//           "client_cert": "/path/to/client_cert",
//           "client_key": "/path/to/client_key"
//         }
//       },
//       // when using rdbms as storage method
//       "database": "database",
//       "schema": "schema",
//       "table_prefix": "rar_",
//       "properties": {
//         "use_unicode": true,
//         "character_encoding": "utf8"
//       },
//       // when using ldap as storage method
//       "role_dn": "ou=roles",
//     },
//     "ldap": { // when using ldap for user and groups definition storage
//       "enabled": false,
//       "host": "localhost",
//       "port": 389,
//       "auth": {
//         "user": "user",
//         "password": "password"
//         "client_ssl": {
//           "ca_cert": "/path/to/ca_cert",
//           "client_cert": "/path/to/client_cert",
//           "client_key": "/path/to/client_key"
//         }
//       },
//       "base_dn": "dc=example,dc=com",
//       "user_dn": "ou=users",
//       "group_dn": "ou=groups",
//       "user_filter": "(&(objectClass=person)(sAMAccountName=%s))",
//       "group_filter": "(&(objectClass=group)(member=%s))"
//     }
//   }

pub const PACKAGE_VERSION: semver::Version = semver::Version::new(
    result::unwrap!(u64::from_str_radix(env!("CARGO_PKG_VERSION_MAJOR"), 10)),
    result::unwrap!(u64::from_str_radix(env!("CARGO_PKG_VERSION_MINOR"), 10)),
    result::unwrap!(u64::from_str_radix(env!("CARGO_PKG_VERSION_PATCH"), 10)),
);

use std::{io::Error, path::PathBuf};

use bon::Builder;
use konst::result;
use libc::dev_t;
use nix::unistd::{Gid, Group, Pid, Uid, User, getgroups};
use serde::{Deserialize, Serialize, Serializer, ser::SerializeMap};
use serde_json::{Map, Value};

/// [`println!`] that ignores write errors: a privileged program must not panic because its
/// output is a closed pipe (`dosr -i | true` gets `EPIPE`, since Rust ignores `SIGPIPE`).
#[macro_export]
macro_rules! println_ignore_io_error {
    ($($tt:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stdout(), $($tt)*);
    }};
}

/// [`print!`] that ignores write errors, see [`println_ignore_io_error`].
#[macro_export]
macro_rules! print_ignore_io_error {
    ($($tt:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::write!(::std::io::stdout(), $($tt)*);
    }};
}

/// [`eprintln!`] that ignores write errors, see [`println_ignore_io_error`].
#[macro_export]
macro_rules! eprintln_ignore_io_error {
    ($($tt:tt)*) => {{
        use ::std::io::Write as _;
        let _ = ::std::writeln!(::std::io::stderr(), $($tt)*);
    }};
}

// `println!` and the like panic when the output is a closed pipe (`EPIPE`, since Rust ignores
// `SIGPIPE`): outside the tests, the `*_ignore_io_error` macros of rootasrole-core are used.
#[cfg(not(test))]
#[allow(unused_macros)]
macro_rules! println {
    ($($tt:tt)*) => {
        compile_error!("println! panics on EPIPE, use println_ignore_io_error!")
    };
}
#[cfg(not(test))]
#[allow(unused_macros)]
macro_rules! print {
    ($($tt:tt)*) => {
        compile_error!("print! panics on EPIPE, use print_ignore_io_error!")
    };
}
#[cfg(not(test))]
#[allow(unused_macros)]
macro_rules! eprintln {
    ($($tt:tt)*) => {
        compile_error!("eprintln! panics on EPIPE, use eprintln_ignore_io_error!")
    };
}
#[cfg(not(test))]
#[allow(unused_macros)]
macro_rules! eprint {
    ($($tt:tt)*) => {
        compile_error!("eprint! panics on EPIPE, use eprintln_ignore_io_error!")
    };
}

//pub mod api;
pub mod database;
//pub mod plugin;
pub mod file;
#[cfg(feature = "ldap")]
pub mod ldap;
pub mod log;
pub mod util;

use crate::database::{
    ser::{Unknown, field},
    versionning::VersionedData,
};
#[cfg(feature = "ldap")]
use crate::ldap::LdapSettings;
use crate::util::{Either, RAR_CFG_TYPE, StorageMethod};

#[derive(Debug, Builder)]
#[allow(clippy::missing_errors_doc)]
pub struct Cred {
    #[builder(with = || -> Result<_,Error> {
        let uid = Uid::current();
        User::from_uid(uid)?.ok_or_else(|| Error::other("User not found"))})
    ]
    pub user: User,
    #[builder(with = || -> Result<_,Error> {
        Ok(getgroups()?
        .iter()
        .map(|gid| Either::from(Group::from_gid(*gid).ok().flatten().ok_or(*gid)))
        .collect())
    })]
    pub groups: Vec<Either<Group, Gid>>,
    pub tty: Option<dev_t>,
    #[builder(default = nix::unistd::getppid(), into)]
    pub ppid: Pid,
    /// The current directory of the caller: none when it was removed, getcwd(3) fails then.
    #[builder(with = || -> Result<_, std::io::Error> { std::env::current_dir() })]
    pub curdir: Option<PathBuf>,
}

/// Where the policy is. CBOR writes `immutable` and `path` under one character, like
/// [`SettingsContent`].
#[derive(Deserialize, Debug, Clone, Builder, Default, PartialEq, Eq)]
pub struct RemoteStorageSettings {
    #[serde(alias = "i")]
    #[builder(name = not_immutable,with = || false)]
    pub immutable: Option<bool>,
    #[serde(alias = "p")]
    #[builder(into)]
    pub path: Option<PathBuf>,
    #[cfg(feature = "sgbd")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[cfg(feature = "sgbd")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[cfg(feature = "sgbd")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<ConnectionAuth>,
    #[cfg(feature = "sgbd")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[cfg(feature = "sgbd")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[cfg(feature = "sgbd")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table_prefix: Option<String>,
    #[cfg(feature = "sgbd")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub properties: Option<Properties>,
    /// The fields that this version does not know, kept when the policy is saved again
    #[serde(default, flatten)]
    #[builder(default)]
    pub extra_fields: Map<String, Value>,
}

impl Serialize for RemoteStorageSettings {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let human_readable = serializer.is_human_readable();
        let mut map = serializer.serialize_map(None)?;
        if let Some(immutable) = &self.immutable {
            map.serialize_entry(field(human_readable, "immutable", "i"), immutable)?;
        }
        if let Some(path) = &self.path {
            map.serialize_entry(field(human_readable, "path", "p"), path)?;
        }
        // not designed yet: their names are not shortened
        #[cfg(feature = "sgbd")]
        {
            if let Some(host) = &self.host {
                map.serialize_entry("host", host)?;
            }
            if let Some(port) = &self.port {
                map.serialize_entry("port", port)?;
            }
            if let Some(auth) = &self.auth {
                map.serialize_entry("auth", auth)?;
            }
            if let Some(database) = &self.database {
                map.serialize_entry("database", database)?;
            }
            if let Some(schema) = &self.schema {
                map.serialize_entry("schema", schema)?;
            }
            if let Some(table_prefix) = &self.table_prefix {
                map.serialize_entry("table_prefix", table_prefix)?;
            }
            if let Some(properties) = &self.properties {
                map.serialize_entry("properties", properties)?;
            }
        }
        for (key, value) in &self.extra_fields {
            map.serialize_entry(key, &Unknown(value))?;
        }
        map.end()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Properties {
    pub use_unicode: bool,
    pub character_encoding: String,
}

/// The storage settings of the root file, which CBOR writes under one character, like the
/// policy.
#[derive(Deserialize, Debug, Clone, Builder, PartialEq, Eq, Default)]
pub struct SettingsContent {
    #[serde(alias = "m")]
    #[builder(default = RAR_CFG_TYPE, into)]
    pub method: StorageMethod,
    #[serde(alias = "s")]
    pub settings: Option<RemoteStorageSettings>,

    #[cfg(feature = "ldap")]
    #[serde(alias = "l")]
    pub ldap: Option<LdapSettings>,
    /// The fields that this version does not know, kept when the policy is saved again
    #[serde(default, flatten)]
    #[builder(default)]
    pub extra_fields: Map<String, Value>,
}

impl Serialize for SettingsContent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let human_readable = serializer.is_human_readable();
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry(field(human_readable, "method", "m"), &self.method)?;
        if let Some(settings) = &self.settings {
            map.serialize_entry(field(human_readable, "settings", "s"), settings)?;
        }
        #[cfg(feature = "ldap")]
        if let Some(ldap) = &self.ldap {
            map.serialize_entry(field(human_readable, "ldap", "l"), ldap)?;
        }
        for (key, value) in &self.extra_fields {
            map.serialize_entry(key, &Unknown(value))?;
        }
        map.end()
    }
}

/// The storage settings of a root file next to its version, as dosr reads them.
impl VersionedData for SettingsContent {
    fn serialize_entries<M: SerializeMap>(
        &self,
        map: &mut M,
        human_readable: bool,
    ) -> Result<(), M::Error> {
        map.serialize_entry(field(human_readable, "storage", "s"), self)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ConnectionAuth {
    pub user: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ssl: Option<ClientSsl>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ClientSsl {
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_cert: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_key: Option<String>,
}

#[cfg(feature = "sgbd")]
compile_error!("SGBD feature is not yet implemented");

#[cfg(feature = "ldap")]
compile_error!("LDAP feature is not yet implemented");
