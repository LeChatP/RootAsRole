//! The process that runs the command, adapted from sudo-rs: [`ExecRunner`] is the `ParentClosure`
//! of `src/exec/use_pty/parent.rs`, with the pty, and `run_no_pty` its `src/exec/no_pty.rs`.
//!
//! Where it differs from sudo-rs, and why:
//! - a message to the monitor is sent at once, not queued until the backchannel can be written:
//!   it is a few bytes, which the buffer of the socket takes.
//! - on `SIGTTOU` or `SIGTTIN` of the command, dosr in the foreground resumes it in the foreground
//!   whether the terminal was raw already or not: sudo-rs only does when it was not raw yet, and
//!   otherwise suspends itself, so a command that asked for the terminal twice stopped.
//! - the pty is given to the caller by default, see `crate::pty`.
//! - an optional [`IoLogger`] logs the session.
//! - without a pty, the signals are read in a plain loop with `try_wait`, not an event loop: it
//!   waits in `poll` on the signal pipe, whose frames bring `SIGCHLD` too.

use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Command, Stdio};

use log::{debug, error, trace, warn};

use crate::monitor::backchannel::{
    Backchannel, MonitorMessage, ParentMessage, RUNNER_SIGNALS_NO_PTY, RUNNER_SIGNALS_WITH_PTY,
    is_forward_signal_allowed,
};
use crate::orchestrator::{Orchestrator, PreExecContext};

use super::event::{EventRegistry, PollEvent, Process, StopReason};
use super::pipe::{IoLogger, Pipe, io_logger_sealed};
use super::pty::{Pty, PtyLeader};
use super::signal::{
    SignalStream, give_signals_to_the_command, ignored_by_the_caller, register_signal_handler,
    signal_child, terminate_child, terminate_process,
};
use super::terminal::{ProcessId, TermSize, TerminalExt, UserTerm};

pub struct SimpleFileLogger {
    file: std::fs::File,
}

impl SimpleFileLogger {
    /// The logged data may contain secrets typed in the session, so the file is created
    /// with mode 0600 and a symbolic link is never followed. The caller is still responsible
    /// for choosing a path inside a directory that other users cannot write to.
    /// # Errors
    /// Returns an error if the log file cannot be created or opened.
    /// This can happen due to reasons such as insufficient permissions, invalid file path, or disk issues.
    pub fn new(path: &str) -> io::Result<Self> {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        Ok(Self { file })
    }
}

impl io_logger_sealed::Sealed for SimpleFileLogger {
    fn log_input(&mut self, data: &[u8]) {
        use std::io::Write;
        if let Err(e) = write!(self.file, "IN {}: ", data.len()) {
            error!("Logger: failed to write input prefix: {e}");
            return;
        }
        if let Err(e) = self.file.write_all(data) {
            error!("Logger: failed to write input data: {e}");
            return;
        }
        if let Err(e) = self.file.write_all(b"\n") {
            error!("Logger: failed to write input newline: {e}");
        }
    }

    fn log_output(&mut self, data: &[u8]) {
        use std::io::Write;
        if let Err(e) = write!(self.file, "OUT {}: ", data.len()) {
            error!("Logger: failed to write output prefix: {e}");
            return;
        }
        if let Err(e) = self.file.write_all(data) {
            error!("Logger: failed to write output data: {e}");
            return;
        }
        if let Err(e) = self.file.write_all(b"\n") {
            error!("Logger: failed to write output newline: {e}");
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
pub struct ExecRunner {
    pipe: Pipe<UserTerm, PtyLeader>,
    signal_stream: &'static SignalStream,
    // monitor_pid is used instead of child process handle
    monitor_pid: i32,
    backchannel: Backchannel,
    command_pid: i32,
    parent_pgrp: ProcessId,
    tty_size: TermSize,
    foreground: bool,
    term_raw: bool,
    preserve_oflag: bool,
    // dosr gives the keys of the user's terminal to the command, when it is in the foreground: the
    // input of the command is the terminal, or the command asked for it (SIGTTIN, SIGTTOU)
    relay_input: bool,
}

#[derive(Clone, Copy, Debug)]
pub enum RunnerEvent {
    PipeLeft(PollEvent),
    PipeRight(PollEvent),
    Signal,
    Backchannel,
}

impl Process for ExecRunner {
    type Event = RunnerEvent;
    type Break = io::Error;
    type Exit = std::process::ExitStatus;

    fn on_event(&mut self, event: Self::Event, registry: &mut EventRegistry<Self>) {
        match event {
            RunnerEvent::PipeLeft(e) => {
                trace!("runner: pipe left event {e:?}");
                // As sudo-rs does: a terminal that is gone (hung up, revoked) is no longer
                // polled, and the command goes on with the SIGHUP of the kernel, which it may
                // ignore (nohup); breaking the loop here terminated it.
                if self
                    .pipe
                    .left()
                    .as_tty()
                    .and_then(|tty| tty.tcgetsid())
                    .is_err()
                {
                    warn!("runner: the terminal is gone, its events are ignored");
                    self.pipe.ignore_events(registry);
                } else if let Err(err) = self.pipe.on_left_event(e, registry) {
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) {
                        debug!("runner: terminal event {e:?}: {err}");
                    } else if e == PollEvent::Readable {
                        // a read that fails fails again at each poll that finds it readable
                        warn!("runner: cannot read the terminal, its input is ignored: {err}");
                        self.relay_input = false;
                        self.pipe.disable_input(registry);
                    } else {
                        debug!("runner: terminal event {e:?}: {err}");
                    }
                }
            }
            RunnerEvent::PipeRight(e) => {
                trace!("runner: pipe right event {e:?}");
                if let Err(err) = self.pipe.on_right_event(e, registry) {
                    if err.kind() == io::ErrorKind::UnexpectedEof
                        || err.kind() == io::ErrorKind::BrokenPipe
                    {
                        debug!("runner: pipe right closed, checking monitor exit");
                        self.check_monitor_exit(registry);
                    } else {
                        registry.set_break(err);
                    }
                }
            }
            RunnerEvent::Signal => {
                trace!("runner: signal event");
                // Consume all pending signals
                loop {
                    match self.signal_stream.recv() {
                        Ok(info) => self.handle_signal(info, registry),
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => {
                            warn!("runner: signal recv error: {e}");
                            registry.set_break(e);
                            break;
                        }
                    }
                }
            }
            RunnerEvent::Backchannel => self.on_backchannel_readable(registry),
        }
    }
}

impl ExecRunner {
    fn handle_signal(
        &mut self,
        info: crate::signal::SignalInfo,
        registry: &mut EventRegistry<Self>,
    ) {
        debug!("runner: got signal {} from pid {}", info.signal, info.pid);
        match info.signal {
            libc::SIGCHLD => {
                // Potentially monitor exited
                self.check_monitor_exit(registry);
            }
            libc::SIGCONT => {
                debug!("runner: SIGCONT -> resume terminal");
                if let Err(e) = self.resume_terminal(registry) {
                    warn!("runner: cannot set the terminal up again: {e}");
                }
            }
            libc::SIGWINCH => {
                // Propagate resize
                debug!("runner: SIGWINCH -> handle resize");
                let _ = self.handle_sigwinch();
            }
            _ => {
                // Forward signal to monitor process via backchannel
                if is_forward_signal_allowed(info.signal)
                    && !self.is_self_terminating(info.pid)
                    && self
                        .backchannel
                        .send_monitor_message(&MonitorMessage::Signal(info.signal))
                        .is_err()
                {
                    // If send fails, monitor is likely gone
                    warn!(
                        "runner: failed to forward signal {}, checking monitor exit",
                        info.signal
                    );
                    self.check_monitor_exit(registry);
                }
            }
        }
    }

    fn on_backchannel_readable(&mut self, registry: &mut EventRegistry<Self>) {
        trace!("runner: backchannel readable");
        loop {
            match self.backchannel.recv_parent_message() {
                Ok(ParentMessage::CommandPid(pid)) => {
                    debug!("runner: command pid set to {pid}");
                    self.command_pid = pid;
                }
                Ok(ParentMessage::CommandStopped(signal)) => {
                    debug!("runner: command stopped by signal {signal}, suspending");
                    if let Some(foreground) = self.suspend(signal, registry)
                        && self
                            .backchannel
                            .send_monitor_message(&MonitorMessage::Resume { foreground })
                            .is_err()
                    {
                        warn!("runner: failed to resume the command, checking monitor exit");
                        self.check_monitor_exit(registry);
                    }
                    self.pipe.resume_events(registry);
                }
                Ok(ParentMessage::ExitStatus(status)) => {
                    debug!("runner: exit status received: {status}");
                    registry.set_exit(std::process::ExitStatus::from_raw(status));
                    break;
                }
                Ok(ParentMessage::Error(err)) => {
                    warn!("runner: error from monitor: {err}");
                    registry.set_break(io::Error::other(err));
                    break;
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    // If monitor closes connection, it usually means it exited.
                    if e.kind() == io::ErrorKind::UnexpectedEof
                        || e.kind() == std::io::ErrorKind::ConnectionReset
                    {
                        warn!("runner: backchannel closed, checking monitor exit");
                        self.check_monitor_exit(registry);
                        break;
                    }
                    warn!("runner: backchannel recv error: {e}");
                    registry.set_break(e);
                    break;
                }
            }
        }
    }

    fn handle_sigwinch(&mut self) -> io::Result<()> {
        let new_size = self.pipe.left().get_size()?;
        if new_size != self.tty_size {
            debug!("runner: resize {} -> {}", self.tty_size, new_size);
            self.pipe.right().set_size(&new_size)?;
            self.tty_size = new_size;

            if self.command_pid > 0 {
                debug!("runner: send SIGWINCH to pgid {}", self.command_pid);
                // SAFETY: killpg does not access memory, it only sends a signal to the command process group
                unsafe { libc::killpg(self.command_pid, libc::SIGWINCH) };
            }
        }
        Ok(())
    }

    /// Suspend dosr with the stopped command, like a shell job, and tell how to resume the
    /// command once dosr is continued: `Some(true)` with the pty in its foreground, `Some(false)`
    /// in the background, `None` to leave it stopped.
    fn suspend(&mut self, signal: libc::c_int, registry: &mut EventRegistry<Self>) -> Option<bool> {
        // A SIGCONT received while suspending would resume the terminal a second time.
        let _ignore_sigcont = SignalDisposition::set(libc::SIGCONT, libc::SIG_IGN)
            .inspect_err(|e| warn!("runner: cannot ignore SIGCONT: {e}"))
            .ok();

        if matches!(signal, libc::SIGTTOU | libc::SIGTTIN) {
            // The command wants the terminal: when dosr is in the foreground, the command is
            // resumed at once, whether the terminal was already raw or not (see the doc of the module).
            // Otherwise, once dosr is in the foreground again.
            self.relay_input = true;
            if let Err(e) = self.resume_terminal(registry) {
                // the user's terminal was revoked
                warn!("runner: cannot give the terminal to the command: {e}");
                return None;
            }
            if self.foreground {
                return Some(true);
            }
        }

        self.pipe.ignore_events(registry);
        if self.term_raw {
            match self.pipe.left_mut().restore(false) {
                Ok(()) => self.term_raw = false,
                Err(e) => warn!("runner: cannot restore the terminal settings: {e}"),
            }
        }

        // Stop the job of dosr with the same signal, with its default action.
        let default_action = if signal == libc::SIGSTOP {
            None
        } else {
            SignalDisposition::set(signal, libc::SIG_DFL)
                .inspect_err(|e| warn!("runner: cannot set the default action of {signal}: {e}"))
                .ok()
        };
        // dosr is in the group, which therefore exists: a test of its leader (kill, as sudo-rs
        // does) found no group in a pipeline whose first command had ended (true | dosr cmd), and
        // terminated the command on ^Z
        // SAFETY: killpg does not access memory
        let suspended = unsafe { libc::killpg(self.parent_pgrp.inner(), signal) == 0 };
        drop(default_action);

        if !suspended {
            error!("runner: no process group to suspend, terminating the command");
            terminate_process(self.command_pid, true);
            return None;
        }
        // dosr was continued
        if self.command_pid <= 0 || self.resume_terminal(registry).is_err() {
            return None;
        }
        Some(self.term_raw)
    }

    /// Set the terminals up again when dosr is continued, after a suspension or on `SIGCONT`, or
    /// when the command asks for the terminal. In the foreground, the settings of the user go to
    /// the pty, and the terminal is raw and read when dosr relays the keys: raw without being
    /// read, it would take no key, not even ^C. In the background, the terminal is the one of the
    /// shell or of another job, whose settings are not those of the user for the command (bash
    /// at its prompt has neither echo nor canonical mode, and bash 5.2 brings a running job to
    /// the foreground with fg without SIGCONT); and a read of it fails with `EIO` (dosr ignores
    /// `SIGTTIN`), again at each poll that finds it readable, so it is not read.
    fn resume_terminal(&mut self, registry: &mut EventRegistry<Self>) -> io::Result<()> {
        self.check_foreground()?;
        if !self.foreground {
            self.term_raw = false;
            self.pipe.disable_input(registry);
            return Ok(());
        }
        // the user may have changed the settings while dosr was stopped; raw, they are those of
        // dosr, not of the user
        if !self.term_raw {
            self.pipe.left().copy_to(self.pipe.right())?;
        }
        if self.relay_input {
            if self
                .pipe
                .left_mut()
                .set_raw_mode(false, self.preserve_oflag)
                .is_ok()
            {
                self.term_raw = true;
            }
            self.pipe.enable_input(registry);
        }
        Ok(())
    }

    /// Check whether dosr is in the foreground of the user's terminal.
    fn check_foreground(&mut self) -> io::Result<()> {
        let pgrp = self.pipe.left().as_tty()?.tcgetpgrp()?;
        self.foreground = pgrp == self.parent_pgrp;
        Ok(())
    }

    fn is_self_terminating(&self, signaler_pid: libc::pid_t) -> bool {
        is_self_terminating(signaler_pid, self.command_pid)
    }

    fn check_monitor_exit(&mut self, registry: &mut EventRegistry<Self>) {
        let mut status = 0;
        // SAFETY: waitpid only writes the exit status through a pointer to a local integer
        let res = unsafe { libc::waitpid(self.monitor_pid, &raw mut status, libc::WNOHANG) };
        if res > 0 {
            debug!("runner: monitor exited with status {status}");
            // the output left and the terminal are done after the event loop
            registry.set_exit(std::process::ExitStatus::from_raw(status));
        }
    }
}

/// # Errors
/// Returns an error if the execution fails due to :
/// - Failure to fork process
/// - Failure in setting up the PTY
/// - Failure in setting up signal handlers
/// - Failure in the backchannel communication
/// - Failure in the orchestrator's pre-exec function
/// - Failure in spawning the command execution
pub fn run_no_pty(
    mut command: Command,
    orchestrator: Orchestrator,
) -> io::Result<std::process::ExitStatus> {
    // before the handlers of the runner
    let ignored = ignored_by_the_caller();
    let original_set = block_all_signals();

    // initialize signals BEFORE spawning child to minimize race window
    let signal_stream = SignalStream::init()?;
    for &sig in RUNNER_SIGNALS_NO_PTY {
        register_signal_handler(sig)?;
    }
    debug!("runner(no_pty): signal handlers installed");

    // orchestration: set up pre_exec hooks before spawning
    // Also restore the signal mask in the child so forwarded signals are delivered.
    let child_sigset = original_set;
    // SAFETY: the closure runs in the forked child right before exec. This process is single-threaded,
    // so the child cannot inherit a lock held by another thread, and the orchestrator steps are
    // written to run in this context (see `Orchestrator::run`).
    unsafe {
        let ctx = PreExecContext::empty();
        command.pre_exec(move || {
            give_signals_to_the_command(ignored);
            restore_signals(child_sigset);
            orchestrator.run(&ctx)
        });
    }

    let mut child = command.spawn()?;
    let child_pid =
        i32::try_from(child.id()).map_err(|_| io::Error::other("child pid out of range"))?;
    debug!("runner(no_pty): child pid {child_pid}");

    restore_signals(original_set);

    // event loop for signals
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }

        match signal_stream.recv() {
            Ok(info) => {
                match info.signal {
                    libc::SIGCHLD => {
                        if let Some(status) = child.try_wait()? {
                            return Ok(status);
                        }
                    }
                    // the command is not reaped: try_wait reaps it, and the loop then returns
                    libc::SIGALRM => terminate_child(child_pid, false),
                    libc::SIGWINCH => {
                        let _ = signal_child(child_pid, libc::SIGWINCH, false);
                    }
                    _ => {
                        if is_self_terminating(info.pid, child_pid) {
                            continue;
                        }
                        if is_forward_signal_allowed(info.signal)
                            && let Err(e) = signal_child(child_pid, info.signal, false)
                        {
                            warn!("runner(no_pty): cannot forward signal {}: {e}", info.signal);
                        }
                    }
                }
            }
            // the pipe is empty: wait for the next frame, SIGCHLD included, instead of spinning
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait_readable(signal_stream)?,
            Err(e) => return Err(e),
        }
    }
}

/// Blocks until `fd` can be read, or has hung up.
fn wait_readable(fd: &impl AsFd) -> io::Result<()> {
    let mut pollfd = libc::pollfd {
        fd: fd.as_fd().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        // SAFETY: one valid pollfd, which poll writes revents into
        if unsafe { libc::poll(&raw mut pollfd, 1, -1) } >= 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// # Errors
/// Returns an error if the execution fails due to :
/// - Failure to fork process
/// - Failure in setting up the PTY
/// - Failure in setting up signal handlers
/// - Failure in the backchannel communication
/// - Failure in the orchestrator's pre-exec function
/// - Failure in spawning the command execution
pub fn run(
    command: Command,
    orchestrator: Orchestrator,
    logger: Option<Box<dyn IoLogger>>,
) -> io::Result<std::process::ExitStatus> {
    run_with_pty_setup(command, orchestrator, logger, |_| Ok(()))
}

/// Like [`run`], and when the command gets a pty, `pty_setup` prepares it before the command
/// starts, for example to give it to the user that the command runs as.
///
/// # Errors
/// Returns the errors of [`run`], and the error of `pty_setup`, before the command starts.
pub fn run_with_pty_setup(
    command: Command,
    orchestrator: Orchestrator,
    logger: Option<Box<dyn IoLogger>>,
    pty_setup: impl FnOnce(&Pty) -> io::Result<()>,
) -> io::Result<std::process::ExitStatus> {
    match UserTerm::open() {
        Ok(term) => run_in_pty(command, orchestrator, logger, term, pty_setup),
        Err(_) => run_no_pty(command, orchestrator),
    }
}

/// This function manages command execution with a Pty, and TWO forks (so 3 processes):
///
/// 1. Parent - monitor signals and I/O
/// 2. Monitor - forward signals, detect issues (command exits)
/// 3. Command - the executed command
///
/// (Parent --> monitor --> Command)
///
/// This allows to :
/// - Better signal management
/// - Better error management
/// - Better termination process
/// - Better TTY management.
///
/// # Errors
/// Returns an error if the execution fails due to :
/// - Failure to fork process
/// - Failure in setting up the PTY
/// - Failure in setting up signal handlers
/// - Failure in the backchannel communication
/// - Failure in the orchestrator's pre-exec function
/// - Failure in spawning the command execution
pub fn run_with_pty(
    command: Command,
    orchestrator: Orchestrator,
    logger: Option<Box<dyn IoLogger>>,
    user_term: UserTerm,
) -> io::Result<std::process::ExitStatus> {
    run_in_pty(command, orchestrator, logger, user_term, |_| Ok(()))
}

#[allow(clippy::too_many_lines)]
fn run_in_pty(
    command: Command,
    orchestrator: Orchestrator,
    logger: Option<Box<dyn IoLogger>>,
    mut user_term: UserTerm,
    pty_setup: impl FnOnce(&Pty) -> io::Result<()>,
) -> io::Result<std::process::ExitStatus> {
    // before the handlers of the runner and of the monitor
    let ignored = ignored_by_the_caller();
    let original_set = block_all_signals();

    // SAFETY: getpgrp does not access memory
    let parent_pgrp = ProcessId::new(unsafe { libc::getpgrp() });
    let mut foreground = user_term
        .as_tty()
        .ok()
        .and_then(|tty| tty.tcgetpgrp().ok())
        .is_some_and(|tty_pgrp| tty_pgrp == parent_pgrp);

    let mut exec_bg = false;
    let mut preserve_oflag = false;
    let mut term_raw = false;

    // initialize signals
    // SIGTTIN and SIGTTOU are ignored to prevent the runner from being suspended
    // when interacting with the terminal in background
    // NOTE: SignalStream initialization is done after fork to match sudo-rs behavior.

    // Create Pty
    let pty = Pty::open()?;
    if let Err(e) = pty_setup(&pty) {
        // the caller goes on without the command: its signals are delivered again
        restore_signals(original_set);
        return Err(e);
    }
    let tty_size = user_term.get_size().unwrap_or_else(|_| TermSize::new(0, 0));
    pty.leader.set_size(&tty_size)?; // set window size by default, resizing comes with features
    debug!("runner(pty): initial tty size {tty_size}");

    let mut command = command;
    let mut stdin_set = false;
    let mut stdout_set = false;
    let mut stderr_set = false;

    if !std::io::stdin().is_terminal_for_pgrp(parent_pgrp) {
        debug!("runner(pty): stdin not a terminal for parent pgrp");
        if std::io::stdin().is_pipe_or_socket() {
            exec_bg = true;
        }
        command.stdin(Stdio::inherit());
        stdin_set = true;
    }

    if !std::io::stdout().is_terminal_for_pgrp(parent_pgrp) {
        debug!("runner(pty): stdout not a terminal for parent pgrp");
        if std::io::stdout().is_pipe_or_socket() {
            exec_bg = true;
            preserve_oflag = true;
        }
        command.stdout(Stdio::inherit());
        stdout_set = true;
    }

    if !std::io::stderr().is_terminal_for_pgrp(parent_pgrp) {
        debug!("runner(pty): stderr not a terminal for parent pgrp");
        command.stderr(Stdio::inherit());
        stderr_set = true;
    }

    if std::io::stdout().is_pipe_or_socket() {
        debug!("runner(pty): stdout is pipe/socket -> background");
        foreground = false;
    }

    if !stdin_set {
        command.stdin(Stdio::from(pty.follower.try_clone()?));
    }
    if !stdout_set {
        command.stdout(Stdio::from(pty.follower.try_clone()?));
    }
    if !stderr_set {
        command.stderr(Stdio::from(pty.follower.try_clone()?));
    }

    // The settings of the user's terminal, before it is raw: the command reads and echoes its
    // input, and writes its lines, like on the user's terminal (sudo-rs exec/use_pty/parent.rs)
    user_term.copy_to(&pty.follower)?;

    // Raw like sudo-rs makes it (exec/use_pty/parent.rs): without ISIG, ^C, ^Z and ^\ reach the
    // pty, whose settings make them signals for the command, unless it reads them as keys (C-c in
    // emacs); and without output processing, done by the pty too (once: with OPOST and ONLCR here,
    // a newline came as CR CR LF, and as CR LF from a command that writes LF to move down). Not
    // with the input of the command from a pipe, whose keys dosr does not read.
    if foreground && !exec_bg {
        debug!("runner(pty): enabling raw mode preserve_oflag={preserve_oflag}");
        match user_term.set_raw_mode(false, preserve_oflag) {
            Ok(()) => term_raw = true,
            Err(e) => warn!("runner(pty): cannot make the terminal raw: {e}"),
        }
    }

    // Create backchannel
    let (mut parent_channel, monitor_channel) = Backchannel::pair()?;
    debug!("runner(pty): backchannel created");

    // TODO: Verify if there isn't a better API for forking
    // FORK: Separate Parent and Monitor
    // SAFETY: Single threaded at this point
    let pid = unsafe { libc::fork() };
    if pid == -1 {
        return Err(io::Error::last_os_error());
    }

    if pid == 0 {
        // --- MONITOR PROCESS ---
        // Close parent execution resources
        drop(pty.leader);
        drop(parent_channel); // Explicitly drop parent's communication channel
        // signal_stream is static reference, no drop needed

        // Execute Monitor Logic
        let res = crate::monitor::exec_monitor_process(
            pty.follower,
            command,
            orchestrator,
            monitor_channel,
            original_set.as_ref(),
            ignored,
            foreground && !exec_bg,
        );

        // `_exit` instead of `exit`, like sudo-rs, to not run the atexit handlers
        // nor flush the IO streams of the parent by accident.
        if let Err(e) = res {
            error!("Monitor failed: {e}");
            // SAFETY: _exit does not return and does not run any destructor or atexit handler
            unsafe { libc::_exit(1) };
        }
        // SAFETY: _exit does not return and does not run any destructor or atexit handler
        unsafe { libc::_exit(0) };
    }

    // --- PARENT PROCESS ---
    let signal_stream = SignalStream::init()?;
    for &sig in RUNNER_SIGNALS_WITH_PTY {
        register_signal_handler(sig)?;
    }
    debug!("runner(pty): signal handlers installed");
    // we ignore SIGTTIN and SIGTOU, no suspend here.
    // SAFETY: SIG_IGN does not install any handler code
    unsafe {
        libc::signal(libc::SIGTTIN, libc::SIG_IGN);
        libc::signal(libc::SIGTTOU, libc::SIG_IGN);
    }
    drop(command);
    drop(pty.follower); // Parent doesn't need follower
    drop(monitor_channel); // Parent doesn't need monitor channel

    pty.leader.set_nonblocking()?;
    debug!("runner(pty): pty leader set nonblocking");

    let mut registry = EventRegistry::new();

    let mut pipe = Pipe::new(
        user_term,
        pty.leader,
        &mut registry,
        RunnerEvent::PipeLeft,
        RunnerEvent::PipeRight,
        logger,
    );

    if !foreground || exec_bg {
        debug!("runner(pty): disabling input (foreground={foreground}, exec_bg={exec_bg})");
        pipe.disable_input(&mut registry);
    }

    // signals
    registry.register_event(signal_stream, PollEvent::Readable, |_| RunnerEvent::Signal);
    registry.register_event(parent_channel.get_mut(), PollEvent::Readable, |_| {
        RunnerEvent::Backchannel
    });

    let mut runner = ExecRunner {
        pipe,
        signal_stream,
        monitor_pid: pid, // Parent tracks monitor
        backchannel: parent_channel,
        command_pid: 0,
        parent_pgrp,
        tty_size,
        foreground,
        term_raw,
        preserve_oflag,
        relay_input: foreground && !exec_bg,
    };

    // HANDSHAKE 1: Send "Start" (Edge) to monitor to let it spawn the command
    // We are ready to handle events.
    if let Err(e) = runner
        .backchannel
        .send_monitor_message(&MonitorMessage::Edge)
    {
        return Err(io::Error::other(format!("Failed to start monitor: {e}")));
    }
    debug!("runner(pty): sent start edge to monitor");

    runner.backchannel.set_nonblocking(true)?;
    debug!("runner(pty): backchannel set nonblocking");

    restore_signals(original_set);

    let res = registry.event_loop(&mut runner);

    // HANDSHAKE 2: Send "Stop" (Edge) to tell monitor to exit
    // If we're here, we are done with outputs.
    // Monitor might already be waiting.
    // We ignore error here as monitor might have died already.
    let _ = runner
        .backchannel
        .send_monitor_message(&MonitorMessage::Edge);
    debug!("runner(pty): sent stop edge to monitor");

    // As sudo-rs does: the output left first, while the terminal is still raw (once restored,
    // the newlines that the pty made CR LF came as CR CR LF), then the settings of the user,
    // without discarding what the user typed ahead (TCSADRAIN), and only in the foreground.
    let _ = runner.pipe.flush_left();
    if runner.term_raw
        && runner
            .pipe
            .left()
            .as_tty()
            .and_then(|tty| tty.tcgetpgrp())
            .is_ok_and(|pgrp| pgrp == runner.parent_pgrp)
        && let Err(e) = runner.pipe.left_mut().restore(false)
    {
        warn!("runner(pty): cannot restore the terminal settings: {e}");
    }

    match res {
        StopReason::Exit(status) => Ok(status),
        StopReason::Break(e) => Err(e),
    }
}

/// Whether a signal sent by `signaler_pid` is one that the command sent itself, which the
/// runner does not give it again, as sudo-rs decides it (`is_self_terminating` of
/// `exec/use_pty/parent.rs` and `exec/no_pty.rs`): sent by the command, by a process of its group,
/// or by a process of the group that dosr leads (without a pty, the command is in it, and a
/// signal to the group reached it already).
///
/// The group of the sender is read when the runner handles the signal, not when it was sent:
/// `siginfo` carries no group. A sender that has already exited and been reaped (a shell that
/// runs `kill 0` and gets the signal itself) is not recognised, and the command gets the signal
/// a second time.
fn is_self_terminating(signaler_pid: libc::pid_t, command_pid: libc::pid_t) -> bool {
    if signaler_pid <= 0 || command_pid <= 0 {
        return false;
    }
    if signaler_pid == command_pid {
        return true;
    }
    // SAFETY: getpgid and getpid do not access memory
    let (signaler_pgrp, dosr_pid) = unsafe { (libc::getpgid(signaler_pid), libc::getpid()) };
    signaler_pgrp == command_pid || signaler_pgrp == dosr_pid
}

/// Changes the action of a signal until it is dropped, then puts the previous action back.
struct SignalDisposition {
    signal: libc::c_int,
    previous: libc::sigaction,
}

impl SignalDisposition {
    fn set(signal: libc::c_int, action: libc::sighandler_t) -> io::Result<Self> {
        // SAFETY: sigaction is a plain C struct, for which all zeroes is a valid value
        let mut new: libc::sigaction = unsafe { std::mem::zeroed() };
        new.sa_sigaction = action;
        // SAFETY: sigaction is a plain C struct, for which all zeroes is a valid value
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: both pointers reference valid sigaction structs that outlive the call
        if unsafe { libc::sigaction(signal, &raw const new, &raw mut previous) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { signal, previous })
    }
}

impl Drop for SignalDisposition {
    fn drop(&mut self) {
        // SAFETY: `previous` was filled by sigaction for this signal, and outlives the call
        if unsafe { libc::sigaction(self.signal, &raw const self.previous, std::ptr::null_mut()) }
            == -1
        {
            warn!(
                "runner: cannot restore the action of signal {}: {}",
                self.signal,
                io::Error::last_os_error()
            );
        }
    }
}

fn block_all_signals() -> Option<libc::sigset_t> {
    // SAFETY: sigset_t is a plain bitmask, for which all zeroes is a valid value
    let mut set = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    // SAFETY: `set` is a valid sigset_t
    unsafe {
        libc::sigfillset(&raw mut set);
    }

    // SAFETY: sigset_t is a plain bitmask, for which all zeroes is a valid value
    let mut old = unsafe { std::mem::zeroed::<libc::sigset_t>() };
    // SAFETY: `set` and `old` are valid sigset_t
    let res = unsafe { libc::sigprocmask(libc::SIG_BLOCK, &raw const set, &raw mut old) };
    if res == -1 { None } else { Some(old) }
}

fn restore_signals(original: Option<libc::sigset_t>) {
    if let Some(set) = original {
        // SAFETY: `set` is a valid sigset_t, and the previous mask is not requested
        unsafe {
            libc::sigprocmask(libc::SIG_SETMASK, &raw const set, std::ptr::null_mut());
        }
    }
}

#[allow(clippy::undocumented_unsafe_blocks)]
#[cfg(test)]
mod tests {
    use super::{SimpleFileLogger, run_no_pty, run_with_pty_setup};
    use crate::MUTEX;
    use crate::orchestrator::{Orchestrator, PreExecContext, PreExecStep, Stage};
    use crate::pipe::io_logger_sealed::Sealed;
    use std::fs;
    use std::io;
    use std::path::PathBuf;
    use std::process::Command;
    use std::thread;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[allow(clippy::unnecessary_wraps)]
    unsafe fn pre_exec_noop(_: PreExecContext) -> io::Result<()> {
        Ok(())
    }

    unsafe fn pre_exec_set_test_env(_: PreExecContext) -> io::Result<()> {
        let key = b"RAR_EXEC_TEST_FLAG\0";
        let value = b"1\0";
        let rc = unsafe { libc::setenv(key.as_ptr().cast(), value.as_ptr().cast(), 1) };
        if rc == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    unsafe fn pre_exec_fail(_: PreExecContext) -> io::Result<()> {
        Err(io::Error::other("pre-exec failure"))
    }

    static NOOP_STEPS: &[PreExecStep] = &[PreExecStep {
        stage: Stage::SESSION,
        run: pre_exec_noop,
    }];

    static SET_ENV_STEPS: &[PreExecStep] = &[PreExecStep {
        stage: Stage::SESSION,
        run: pre_exec_set_test_env,
    }];

    static FAIL_STEPS: &[PreExecStep] = &[PreExecStep {
        stage: Stage::SESSION,
        run: pre_exec_fail,
    }];

    fn unique_log_path(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time before UNIX_EPOCH")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "rar_exec_runner_{name}_{}_{}.log",
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn simple_file_logger_writes_expected_prefixes() {
        let _guard = MUTEX.lock().unwrap();
        let path = unique_log_path("prefixes");
        let mut logger =
            SimpleFileLogger::new(path.to_str().expect("valid temporary file path as UTF-8"))
                .expect("create logger");

        logger.log_input(b"hello");
        logger.log_output(b"world");

        let content = fs::read_to_string(&path).expect("read log file");
        assert!(content.contains("IN 5: hello\n"));
        assert!(content.contains("OUT 5: world\n"));

        let _ = fs::remove_file(path);
    }

    #[test]
    fn simple_file_logger_appends_across_instances() {
        let _guard = MUTEX.lock().unwrap();
        let path = unique_log_path("append");

        {
            let mut first =
                SimpleFileLogger::new(path.to_str().expect("valid temporary file path as UTF-8"))
                    .expect("create first logger");
            first.log_input(b"one");
        }

        {
            let mut second =
                SimpleFileLogger::new(path.to_str().expect("valid temporary file path as UTF-8"))
                    .expect("create second logger");
            second.log_output(b"two");
        }

        let content = fs::read_to_string(&path).expect("read log file");
        assert!(content.contains("IN 3: one\n"));
        assert!(content.contains("OUT 3: two\n"));

        let _ = fs::remove_file(path);
    }

    #[test]
    fn simple_file_logger_supports_empty_payloads() {
        let _guard = MUTEX.lock().unwrap();
        let path = unique_log_path("empty");
        let mut logger =
            SimpleFileLogger::new(path.to_str().expect("valid temporary file path as UTF-8"))
                .expect("create logger");

        logger.log_input(&[]);
        logger.log_output(&[]);

        let content = fs::read_to_string(&path).expect("read log file");
        assert!(content.contains("IN 0: \n"));
        assert!(content.contains("OUT 0: \n"));

        let _ = fs::remove_file(path);
    }

    // suspending dosr sets SIGCONT to ignored and the stop signal to its default action, and must
    // put the previous actions back once dosr is continued
    #[test]
    fn signal_disposition_restores_the_previous_action() {
        fn action(signal: libc::c_int) -> libc::sighandler_t {
            let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { libc::sigaction(signal, std::ptr::null(), &raw mut current) },
                0
            );
            current.sa_sigaction
        }

        let _guard = MUTEX.lock().unwrap();
        let before = action(libc::SIGUSR2);
        {
            let _ignored = super::SignalDisposition::set(libc::SIGUSR2, libc::SIG_IGN)
                .expect("ignore SIGUSR2");
            assert_eq!(action(libc::SIGUSR2), libc::SIG_IGN);
        }
        assert_eq!(action(libc::SIGUSR2), before);
    }

    #[test]
    fn run_no_pty_returns_command_exit_code() {
        let _guard = MUTEX.lock().unwrap();
        let mut command = Command::new("sh");
        command.arg("-c").arg("exit 7");

        let status = run_no_pty(command, Orchestrator::new(NOOP_STEPS)).expect("run command");
        assert_eq!(status.code(), Some(7));
    }

    #[test]
    fn run_no_pty_applies_pre_exec_orchestrator() {
        let _guard = MUTEX.lock().unwrap();
        let mut command = Command::new("sh");
        command
            .arg("-c")
            .arg("test \"$RAR_EXEC_TEST_FLAG\" = \"1\"");

        let status = run_no_pty(command, Orchestrator::new(SET_ENV_STEPS)).expect("run command");
        assert!(status.success());
    }

    /// Whether this thread blocks each of the standard signals.
    fn signal_mask() -> Vec<bool> {
        let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &raw mut set) },
            0
        );
        (1..libc::SIGRTMIN())
            .map(|signal| unsafe { libc::sigismember(&raw const set, signal) } == 1)
            .collect()
    }

    /// The masks `SigBlk` and `SigIgn` of `/proc/<pid>/status` (`self` or a process id).
    fn signal_masks(status: &str) -> (u64, u64) {
        let mask = |name: &str| {
            status
                .lines()
                .find_map(|line| line.strip_prefix(name))
                .map(|hex| u64::from_str_radix(hex.trim(), 16).expect("a hexadecimal mask"))
                .expect("the mask is in the status")
        };
        (mask("SigBlk:"), mask("SigIgn:"))
    }

    // sudo-rs ddc4030e: the command starts with the signal mask of the caller, and ignores no other
    // signal than the caller, although the runner blocks every signal while it waits for it
    #[test]
    fn run_no_pty_starts_the_command_with_the_signals_of_the_caller() {
        let _guard = MUTEX.lock().unwrap();
        let out = std::env::temp_dir().join(format!("rar-exec-signals-{}", std::process::id()));
        // no shell between: a shell changes its own mask
        let mut command = Command::new("/usr/bin/cat");
        command
            .arg("/proc/self/status")
            .stdout(fs::File::create(&out).expect("the output of the command"));
        let caller = signal_masks(
            &fs::read_to_string("/proc/thread-self/status").expect("the status of this thread"),
        );
        let status = run_no_pty(command, Orchestrator::new(NOOP_STEPS)).expect("run command");
        let command = signal_masks(&fs::read_to_string(&out).expect("the status of the command"));
        let _ = fs::remove_file(&out);
        assert!(status.success());
        assert_eq!(
            command.0, caller.0,
            "blocked: {:x} instead of {:x}",
            command.0, caller.0
        );
        assert_eq!(
            command.1 & !caller.1,
            0,
            "ignored: {:x}, the caller {:x}",
            command.1,
            caller.1
        );
    }

    // a signal that the caller ignores stays ignored by the command (nohup, the background jobs
    // of a script), also one that the runner handles (SIGTERM), as under sudo
    #[test]
    fn run_no_pty_keeps_the_signals_that_the_caller_ignores() {
        let _guard = MUTEX.lock().unwrap();
        let ignore = |signal| {
            // SAFETY: SIG_IGN installs no handler code
            unsafe { libc::signal(signal, libc::SIG_IGN) }
        };
        let previous = [ignore(libc::SIGHUP), ignore(libc::SIGTERM)];
        let out = std::env::temp_dir().join(format!("rar-exec-ignored-{}", std::process::id()));
        let mut command = Command::new("/usr/bin/cat");
        command
            .arg("/proc/self/status")
            .stdout(fs::File::create(&out).expect("the output of the command"));
        let status = run_no_pty(command, Orchestrator::new(NOOP_STEPS)).expect("run command");
        for (signal, action) in [libc::SIGHUP, libc::SIGTERM].into_iter().zip(previous) {
            // SAFETY: the disposition that the test process had
            unsafe { libc::signal(signal, action) };
        }
        let (_, ignored) =
            signal_masks(&fs::read_to_string(&out).expect("the status of the command"));
        let _ = fs::remove_file(&out);
        assert!(status.success());
        for signal in [libc::SIGHUP, libc::SIGTERM] {
            assert_ne!(ignored & 1 << (signal - 1), 0, "{signal} in {ignored:x}");
        }
    }

    // without a pty, the runner waits for the signals of the command, SIGCHLD included: it read
    // its empty pipe again at once, and used a whole CPU while the command ran
    #[test]
    fn run_no_pty_waits_without_using_the_cpu() {
        let _guard = MUTEX.lock().unwrap();
        let cpu_of_this_thread = || {
            let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
            // SAFETY: getrusage writes a whole rusage, which is only read when it succeeded
            let usage = unsafe {
                assert_eq!(libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr()), 0);
                usage.assume_init()
            };
            let micros = |t: libc::timeval| {
                u64::try_from(t.tv_sec).unwrap() * 1_000_000 + u64::try_from(t.tv_usec).unwrap()
            };
            micros(usage.ru_utime) + micros(usage.ru_stime)
        };
        let mut command = Command::new("/usr/bin/sleep");
        command.arg("1");
        let before = cpu_of_this_thread();
        let status = run_no_pty(command, Orchestrator::new(NOOP_STEPS)).expect("run command");
        let used = cpu_of_this_thread() - before;
        assert!(status.success());
        assert!(
            used < 200_000,
            "{used} µs of CPU while the command slept 1 s"
        );
    }

    // with a terminal, a failed setup of the pty stops before the command starts; without one,
    // there is no pty to set up and the command runs
    #[test]
    fn run_with_pty_setup_stops_on_a_failed_setup() {
        let _guard = MUTEX.lock().unwrap();
        let dir = std::env::temp_dir().join(format!("rar-pty-setup-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create the test directory");
        let marker = dir.join("ran");
        let mut command = Command::new("/usr/bin/touch");
        command.arg(&marker);
        let mask_before = signal_mask();
        let mut called = false;
        let result = run_with_pty_setup(command, Orchestrator::new(NOOP_STEPS), None, |pty| {
            called = true;
            assert!(!pty.path.as_bytes().is_empty());
            Err(io::Error::other("setup refused"))
        });
        if called {
            let error = result.expect_err("the setup error is returned");
            assert_eq!(error.to_string(), "setup refused");
            assert!(!marker.exists(), "the command did not start");
            assert_eq!(
                signal_mask(),
                mask_before,
                "the signals are delivered again"
            );
        } else {
            assert!(result.expect("run without a pty").success());
            assert!(marker.exists(), "the command ran without a pty");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_no_pty_propagates_pre_exec_failure() {
        let _guard = MUTEX.lock().unwrap();
        let command = Command::new("/usr/bin/true");
        let error = run_no_pty(command, Orchestrator::new(FAIL_STEPS));
        assert!(error.is_err());
    }

    #[test]
    fn run_no_pty_forwards_signals_to_child() {
        let _guard = MUTEX.lock().unwrap();
        let ready_path = std::env::temp_dir().join(format!(
            "rar_exec_runner_ready_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system time before UNIX_EPOCH")
                .as_nanos()
        ));
        let ready_path_for_sender = ready_path.clone();

        let sender = thread::spawn(move || {
            while !ready_path_for_sender.exists() {
                thread::sleep(std::time::Duration::from_millis(10));
            }
            thread::sleep(std::time::Duration::from_millis(50));
            unsafe {
                libc::kill(libc::getpid(), libc::SIGHUP);
            }
        });

        let mut command = Command::new("sh");
        command
            .env("READY_FILE", &ready_path)
            .arg("-c")
            .arg("touch \"$READY_FILE\"; trap 'exit 42' HUP; while :; do sleep 1; done");

        let status = run_no_pty(command, Orchestrator::new(NOOP_STEPS)).expect("run command");
        sender.join().expect("signal sender thread joined");
        let _ = std::fs::remove_file(&ready_path);

        assert_eq!(status.code(), Some(42));
    }

    #[test]
    fn block_and_restore_signals_roundtrip() {
        fn current_mask() -> libc::sigset_t {
            let mut set = unsafe { std::mem::zeroed::<libc::sigset_t>() };
            unsafe {
                libc::sigprocmask(libc::SIG_SETMASK, std::ptr::null(), &raw mut set);
            }
            set
        }

        let original = current_mask();
        let saved = super::block_all_signals();
        assert!(
            saved.is_some(),
            "block_all_signals must return previous set"
        );

        let blocked = current_mask();
        let sigint_blocked =
            unsafe { libc::sigismember(std::ptr::from_ref(&blocked), libc::SIGINT) };
        assert_eq!(sigint_blocked, 1, "SIGINT should be blocked");

        super::restore_signals(saved);
        let restored = current_mask();

        let same = unsafe {
            libc::memcmp(
                std::ptr::from_ref(&original).cast::<libc::c_void>(),
                std::ptr::from_ref(&restored).cast::<libc::c_void>(),
                std::mem::size_of::<libc::sigset_t>(),
            ) == 0
        };
        assert!(same, "signal mask should be restored");
    }
}
