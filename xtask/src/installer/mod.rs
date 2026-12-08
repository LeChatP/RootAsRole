mod build;
pub mod dependencies;
pub mod install;
mod uninstall;

use std::fmt::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::{collections::VecDeque, fmt::Display};

use clap::{Parser, ValueEnum};
use jiff::ZonedDateTime;
use jiff::civil::Date;
use semver::Version;

use anyhow::anyhow;
use capctl::{Cap, CapState};
use log::{debug, info, warn};

use crate::util::path_exe_from_env;
use crate::{
    configure,
    util::{
        OsTarget, PAM_CONFIG_SERVICE, PRIV_BINS, RAR_CFG_DATA_PATH, RAR_CFG_PATH, detect_priv_bin,
        get_os, is_dry_run,
    },
};
pub const RAR_BIN_PATH: &str = env!("RAR_BIN_PATH");
pub const SR_DEST: &str = "dosr";
pub const CHSR_DEST: &str = "chsr";
/// Where install puts the manual pages.
pub const MAN_DIR: &str = "/usr/share/man";
/// The manual pages that build writes in `target/man/`, compressed with gzip, from their source;
/// install copies them into [`MAN_DIR`] (see [`install::man_page_dest`]).
pub const MAN_PAGES: &[(&str, &str)] = &[
    ("resources/man/en_US.md", "dosr.8"),
    ("resources/man/fr_FR.md", "fr/dosr.8"),
];

/// The files that install puts in place, besides the PAM service and the policy: the binaries,
/// and the manual pages when they were built. Uninstall removes them from this list, so that it
/// removes what install put, where install put it.
#[must_use]
pub fn installed_files() -> Vec<PathBuf> {
    let mut files = vec![
        Path::new(RAR_BIN_PATH).join(SR_DEST),
        Path::new(RAR_BIN_PATH).join(CHSR_DEST),
    ];
    files.extend(
        MAN_PAGES
            .iter()
            .filter_map(|(_, page)| install::man_page_dest(Path::new(&format!("{page}.gz")))),
    );
    files
}

#[derive(Debug, Parser, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct InstallOptions {
    #[clap(flatten)]
    pub build_opts: BuildOptions,

    /// Hidden flag used internally when install re-executes itself through a privilege escalator
    #[clap(long, hide = true)]
    pub nested_install: bool,

    /// The OS target for PAM configuration and the packages to check
    /// By default, it tries to autodetect it
    #[clap(long, short)]
    pub os: Option<OsTarget>,

    /// Build the binaries
    #[clap(long, short = 'b')]
    pub build: bool,

    /// Deprecated, does nothing: the packages are checked, and are installed by the administrator
    #[clap(long, short = 'i', hide = true)]
    pub install_dependencies: bool,

    /// Clean the target directory after installing
    #[clap(long, short = 'a')]
    pub clean_after: bool,
}

#[derive(Debug, Parser)]
pub struct UninstallOptions {
    /// Delete all configuration files
    #[clap(long, short = 'c')]
    pub clean_config: bool,

    /// Apply filesystem changes (required)
    #[clap(long)]
    pub apply: bool,

    pub kind: UninstallKind,
}

#[derive(Clone, Debug, ValueEnum)]
pub enum UninstallKind {
    All,
    Sr,
    Capable,
}

impl UninstallKind {
    #[must_use]
    pub const fn is_all(&self) -> bool {
        matches!(self, Self::All)
    }

    #[must_use]
    pub const fn is_sr(&self) -> bool {
        matches!(self, Self::Sr)
    }

    #[must_use]
    pub const fn is_capable(&self) -> bool {
        matches!(self, Self::Capable)
    }
}

#[derive(Debug, Copy, Clone, ValueEnum)]
pub enum Profile {
    Release,
    Debug,
}

impl Profile {
    #[must_use]
    pub const fn is_release(self) -> bool {
        matches!(self, Self::Release)
    }

    #[must_use]
    pub const fn is_debug(self) -> bool {
        matches!(self, Self::Debug)
    }
}

impl Display for Profile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Release => write!(f, "release"),
            Self::Debug => write!(f, "debug"),
        }
    }
}

#[derive(Debug, Parser, Clone)]
pub struct BuildOptions {
    /// The binary to elevate privileges
    #[clap(long, short = 'p', visible_alias = "privbin")]
    pub priv_bin: Option<PathBuf>,

    /// Build the target with debug profile (default is release)
    #[clap(short = 'd', long = "debug", default_value_t = Profile::Release, default_missing_value = "debug", num_args = 0)]
    pub profile: Profile,

    /// The toolchain to use for building sr and chsr.
    #[clap(short, long, default_value = "stable")]
    pub toolchain: Toolchain,

    /// Clean the target directory before building
    #[clap(long = "clean")]
    pub clean_before: bool,
}

impl Display for Toolchain {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = self.channel.to_string();
        if let Some(ref date) = self.date {
            let _ = write!(
                s,
                "-{:04}-{:02}-{:02}",
                date.year(),
                date.month(),
                date.day()
            );
        }
        if let Some(ref host) = self.host {
            let _ = write!(s, "-{host}");
        }
        write!(f, "{s}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toolchain {
    pub channel: Channel,
    pub date: Option<Date>,
    pub host: Option<String>,
}

impl Default for Toolchain {
    fn default() -> Self {
        Self {
            channel: Channel::Stable,
            date: None,
            host: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Channel {
    Stable,
    Beta,
    Nightly,
    Version(Version),
}

impl Display for Channel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stable => write!(f, "stable"),
            Self::Beta => write!(f, "beta"),
            Self::Nightly => write!(f, "nightly"),
            Self::Version(v) => write!(f, "{v}"),
        }
    }
}

impl FromStr for Channel {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self, anyhow::Error> {
        match s.to_lowercase().as_str() {
            "stable" => Ok(Self::Stable),
            "beta" => Ok(Self::Beta),
            "nightly" => Ok(Self::Nightly),
            version => {
                let version = Version::parse(version)?;
                Ok(Self::Version(version))
            }
        }
    }
}

fn parse_date(y: &str, m: &str, d: &str) -> Result<Date, anyhow::Error> {
    // jiff::civil::Date::new expects (i16, i8, i8)
    let y = y.parse::<i16>()?;
    let m = m.parse::<i8>()?;
    let d = d.parse::<i8>()?;

    let date = Date::new(y, m, d).map_err(|e| anyhow!("Invalid date: {e}"))?;

    // Compare against today's date in UTC (or local using ZonedDateTime::now().date())
    let today_utc = ZonedDateTime::now()
        .with_time_zone(jiff::tz::TimeZone::UTC)
        .date();
    if date > today_utc {
        return Err(anyhow!("Date cannot be in the future"));
    }

    Ok(date)
}

impl FromStr for Toolchain {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self, anyhow::Error> {
        let mut parts: VecDeque<&str> = s.split('-').collect();
        if parts.is_empty() {
            return Ok(Self::default());
        }
        let channel = parts
            .pop_front()
            .expect("Failed to get channel part from toolchain string")
            .to_lowercase()
            .as_str()
            .parse::<Channel>()?;
        let mut date = None;
        if parts.len() >= 3 {
            date = parse_date(parts[0], parts[1], parts[2]).ok();
            if date.is_some() {
                parts.pop_front();
                parts.pop_front();
                parts.pop_front();
            }
        }

        let host = parts
            .iter()
            .fold(String::new(), |acc, x| format!("{acc}-{x}"));
        Ok(Self {
            channel,
            date,
            host: if host.is_empty() { None } else { Some(host) },
        })
    }
}

/// What `configure` would change, for a dry run.
fn configure_plan() -> Vec<String> {
    vec![
        format!("deploy /etc/pam.d/{PAM_CONFIG_SERVICE} if it is missing or empty"),
        format!(
            "deploy the policy, {RAR_CFG_PATH} and {RAR_CFG_DATA_PATH}, if missing, immutable when the file system allows it, then run chsr upgrade"
        ),
    ]
}

fn print_plan(what: &str, plan: &[String]) {
    info!("Dry run, nothing is changed: {what} would");
    for step in plan {
        info!("  - {step}");
    }
}

pub fn configure(os: Option<OsTarget>) -> Result<(), anyhow::Error> {
    if is_dry_run() {
        print_plan("configure", &configure_plan());
        return Ok(());
    }
    configure::configure(os)
}

/// The program named with `-p`, as found in the directories of `path` (a `PATH` value), or by its
/// path. A name that is not found is an error: the installer never elevates through another
/// program than the one asked for.
fn resolve_priv_bin(path: &str, name: &Path) -> Result<PathBuf, anyhow::Error> {
    path_exe_from_env(&path.split(':').collect::<Vec<_>>(), name).ok_or_else(|| {
        anyhow!(
            "{}, given with -p, is not an executable file{}",
            name.display(),
            if name.as_os_str().as_encoded_bytes().contains(&b'/') {
                String::new()
            } else {
                " found in PATH".into()
            }
        )
    })
}

/// What the privileged part of `install` would change, for a dry run: these steps change the
/// system without a command that a dry run could print.
fn install_plan(opts: &InstallOptions, priv_bin: Option<&Path>) -> Vec<String> {
    let mut plan = Vec::new();
    let privileged = CapState::get_current().is_ok_and(|state| {
        [Cap::DAC_OVERRIDE, Cap::CHOWN, Cap::SETFCAP]
            .into_iter()
            .all(|cap| state.permitted.has(cap))
    });
    if !privileged {
        let exe = std::env::current_exe()
            .map_or_else(|_| "xtask".into(), |exe| exe.display().to_string());
        plan.push(
            priv_bin
                .map(Path::to_path_buf)
                .or_else(detect_priv_bin)
                .map_or_else(
                    || {
                        format!(
                            "stop: no privilege escalation ({SR_DEST}, {}) was found",
                            PRIV_BINS.join(", ")
                        )
                    },
                    |priv_bin| {
                        format!(
                            "run {} {exe} install --nested-install, to do the rest with privileges",
                            priv_bin.display()
                        )
                    },
                ),
        );
    }
    let profile = opts.build_opts.profile;
    plan.push(format!(
        "copy target/{profile}/{SR_DEST} and target/{profile}/{CHSR_DEST} into {RAR_BIN_PATH} as new files of root, mode 0555"
    ));
    plan.push(format!(
        "give {RAR_BIN_PATH}/{SR_DEST} the file capabilities =p"
    ));
    plan.extend(configure_plan());
    if opts.clean_after {
        plan.push("run cargo clean".into());
    }
    plan
}

pub fn install(opts: &InstallOptions) -> Result<(), anyhow::Error> {
    let os = get_os(opts.os.as_ref())?;
    // the program asked for is checked before the build; another one is only looked for when
    // the installer elevates
    let priv_bin = opts
        .build_opts
        .priv_bin
        .as_deref()
        .map(|name| {
            resolve_priv_bin(
                &std::env::var_os("PATH")
                    .unwrap_or_default()
                    .to_string_lossy(),
                name,
            )
        })
        .transpose()?;
    if opts.install_dependencies {
        warn!(
            "-i is deprecated and does nothing: xtask checks the packages, install the missing ones yourself"
        );
    }
    if opts.build {
        debug!("Building sr and chsr");
        dependencies::check(&os, true)?;
        build::build(&opts.build_opts)?;
    } else {
        dependencies::check(&os, false)?;
    }
    if is_dry_run() {
        print_plan("install", &install_plan(opts, priv_bin.as_deref()));
        return Ok(());
    }
    if opts.nested_install {
        unsafe { std::env::set_var("ROOTASROLE_INSTALLER_NESTED", "1") };
    } else {
        unsafe { std::env::remove_var("ROOTASROLE_INSTALLER_NESTED") };
    }
    if install::install(
        priv_bin.as_deref(),
        opts.build_opts.profile,
        opts.clean_after,
        true,
    )?
    .is_yes()
    {
        Ok(())
    } else {
        configure(Some(os))
    }
}

/// Build, once the packages to build are checked. An OS that is not detected is only warned
/// about: the build tells then.
pub fn build(opts: &BuildOptions) -> Result<(), anyhow::Error> {
    match get_os(None) {
        Ok(os) => dependencies::check(&os, true)?,
        Err(e) => warn!("The packages to build cannot be checked: {e:#}"),
    }
    build::build(opts)
}

/// What `uninstall` would remove, for a dry run or without `--apply`.
fn uninstall_plan(opts: &UninstallOptions) -> Vec<String> {
    let mut plan = Vec::new();
    if opts.kind.is_all() || opts.kind.is_sr() {
        plan.extend(
            installed_files()
                .iter()
                .map(|file| format!("remove {}", file.display())),
        );
        plan.push(if opts.clean_config {
            format!("remove /etc/pam.d/{PAM_CONFIG_SERVICE}")
        } else {
            format!("remove /etc/pam.d/{PAM_CONFIG_SERVICE} if it is the one that install deploys")
        });
        if opts.clean_config {
            plan.push(format!(
                "remove the immutable flags of {RAR_CFG_PATH} and {RAR_CFG_DATA_PATH}, then remove them"
            ));
        }
        plan.push("leave the files that a package owns to its package manager".into());
    }
    plan
}

/// Whether uninstall changes the system: `--apply` is required, and a dry run never does.
fn uninstall_applies(opts: &UninstallOptions) -> bool {
    opts.apply && !is_dry_run()
}

pub fn uninstall(opts: &UninstallOptions) -> Result<(), anyhow::Error> {
    if !uninstall_applies(opts) {
        print_plan("uninstall", &uninstall_plan(opts));
        if !opts.apply {
            info!("Add --apply to uninstall");
        }
        return Ok(());
    }
    uninstall::uninstall(opts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::{DRY_RUN_TEST_LOCK, set_dry_run};

    #[test]
    fn test_uninstall_needs_apply_and_no_dry_run() {
        let _guard = DRY_RUN_TEST_LOCK.lock().unwrap();
        let opts = |apply| UninstallOptions {
            clean_config: false,
            apply,
            kind: UninstallKind::All,
        };
        set_dry_run(false);
        assert!(!uninstall_applies(&opts(false)));
        assert!(uninstall_applies(&opts(true)));
        set_dry_run(true);
        assert!(!uninstall_applies(&opts(true)));
        set_dry_run(false);
        let plan = uninstall_plan(&opts(false)).join("\n");
        assert!(
            plan.contains(&format!("{RAR_BIN_PATH}/{SR_DEST}")),
            "{plan}"
        );
        assert!(!plan.contains(RAR_CFG_PATH), "{plan}");
        let plan = uninstall_plan(&UninstallOptions {
            clean_config: true,
            apply: true,
            kind: UninstallKind::All,
        })
        .join("\n");
        assert!(plan.contains(RAR_CFG_PATH), "{plan}");
        assert!(plan.contains(RAR_CFG_DATA_PATH), "{plan}");
    }

    #[test]
    fn test_a_privilege_program_that_is_not_found_stops_the_installation() {
        // it fell back to the detection, which took a dosr without policy
        let error = resolve_priv_bin("/usr/bin:/bin", Path::new("systemd-run0"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("systemd-run0") && error.contains("PATH"),
            "{error}"
        );
        let error = resolve_priv_bin("/usr/bin", Path::new("/nowhere/sudo"))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("/nowhere/sudo") && !error.contains("PATH"),
            "{error}"
        );
        assert_eq!(
            resolve_priv_bin("/rar-nowhere:/bin:/usr/bin", Path::new("sh")).unwrap(),
            PathBuf::from("/bin/sh")
        );
    }

    #[test]
    fn test_uninstall_removes_what_install_put_where_install_put_it() {
        let files = installed_files();
        // uninstall removed the relative paths "dosr" and "chsr", in the working directory
        for file in &files {
            assert!(file.is_absolute(), "{}", file.display());
        }
        for expected in [
            Path::new(RAR_BIN_PATH).join(SR_DEST),
            Path::new(RAR_BIN_PATH).join(CHSR_DEST),
            PathBuf::from("/usr/share/man/man8/dosr.8.gz"),
            PathBuf::from("/usr/share/man/fr/man8/dosr.8.gz"),
        ] {
            assert!(files.contains(&expected), "{}", expected.display());
        }
        // the pages are copied from the paths that build writes, relative to target/man
        assert_eq!(
            install::man_page_dest(Path::new("dosr.8.gz")),
            Some(PathBuf::from("/usr/share/man/man8/dosr.8.gz"))
        );
        assert_eq!(
            install::man_page_dest(Path::new("fr/dosr.8.gz")),
            Some(PathBuf::from("/usr/share/man/fr/man8/dosr.8.gz"))
        );
    }
}
