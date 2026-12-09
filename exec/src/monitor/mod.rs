//! The monitor, between the runner and the command, adapted from sudo-rs
//! (`src/exec/use_pty/monitor.rs`).
//!
//! Where it differs from sudo-rs, and why:
//! - the command runs the pre-exec steps of an [`Orchestrator`] (credentials, capabilities,
//!   workdir...) before its exec.
//! - in the foreground, the command checks once that the pty is in its process group, and warns
//!   otherwise, where sudo-rs waits for it: a command that reads the pty before the monitor gives
//!   it is stopped by `SIGTTIN`, and the runner resumes it in the foreground.
//! - the exit status is sent as soon as `SIGCHLD` reports it; after the red light, the monitor
//!   gives the pty back to its own group and terminates what is left of the command, where sudo-rs
//!   terminates first and sends the status after.
//! - a signal goes to the process group of the command, as in sudo-rs, with `CAP_KILL` when the
//!   command runs as another user (see `crate::signal::signal_child`).

use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::process::CommandExt;
use std::process::Command;

use crate::event::{EventRegistry, PollEvent, Process};
use crate::orchestrator::{Orchestrator, PreExecContext};
use crate::pty::PtyFollower;
use crate::signal::{
    SignalInfo, SignalStream, give_signals_to_the_command, register_signal_handler, signal_child,
    terminate_child,
};
use crate::terminal::{ProcessId, TerminalExt};
use libc::SIGCHLD;
use log::{debug, error, trace, warn};

pub mod backchannel;
use self::backchannel::{
    Backchannel, MONITOR_SIGNALS, MonitorMessage, ParentMessage, is_forward_signal_allowed,
};

pub struct MonitorClosure {
    command_pid: Option<libc::pid_t>,
    command_pgrp: libc::pid_t,
    monitor_pgrp: libc::pid_t,
    pty_follower: PtyFollower,
    signal_stream: &'static SignalStream,
    backchannel: Backchannel,
    err_reader: std::os::unix::net::UnixStream,
    err_handle: crate::event::EventHandle,
}

#[derive(Clone, Copy, Debug)]
pub enum MonitorEvent {
    Signal,
    Backchannel,
    ErrPipe,
}

impl Process for MonitorClosure {
    type Event = MonitorEvent;
    type Break = io::Error;
    type Exit = ();

    fn on_event(&mut self, event: Self::Event, registry: &mut EventRegistry<Self>) {
        match event {
            MonitorEvent::ErrPipe => {
                use std::io::Read;
                let mut buf = [0u8; 1024];
                match self.err_reader.read(&mut buf) {
                    Ok(0) => {
                        // EOF: stop polling this FD to avoid busy loop
                        trace!("monitor: err pipe EOF");
                        self.err_handle.ignore(registry);
                    }
                    Ok(n) => {
                        let err_msg = String::from_utf8_lossy(&buf[..n]).to_string();
                        warn!("monitor: exec error: {err_msg}");
                        if let Err(e) = self
                            .backchannel
                            .send_parent_message(&ParentMessage::Error(err_msg.clone()))
                        {
                            // Backchannel failure suggests parent is gone; log and continue
                            error!("Failed to send error message to parent: {e}");
                        }

                        if let Some(pid) = self.command_pid {
                            let mut status = 0;
                            // SAFETY: waitpid only writes the exit status through a pointer to a local integer
                            unsafe { libc::waitpid(pid, &raw mut status, 0) };
                            let _ = self
                                .backchannel
                                .send_parent_message(&ParentMessage::ExitStatus(status));
                            self.command_pid = None;
                        }

                        registry
                            .set_break(io::Error::other(format!("Child process error: {err_msg}")));
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => registry.set_break(e),
                }
            }
            MonitorEvent::Signal => loop {
                match self.signal_stream.recv() {
                    Ok(info) => self.handle_signal(info, registry),
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        warn!("monitor: signal recv error: {e}");
                        registry.set_break(e);
                        break;
                    }
                }
            },
            MonitorEvent::Backchannel => {
                trace!("monitor: backchannel readable");
                match self.backchannel.recv_monitor_message() {
                    Ok(MonitorMessage::Signal(sig)) => {
                        debug!("monitor: signal from parent {sig}");
                        if is_forward_signal_allowed(sig) {
                            // the command is the child of the monitor, not reaped while it is set;
                            // the signal goes to its process group, as in sudo-rs
                            // (exec/use_pty/monitor.rs, send_signal): `sh -c 'a | b'` ends with
                            // `a` and `b`, which kept the pty otherwise
                            if let Some(pid) = self.command_pid {
                                if sig == libc::SIGALRM {
                                    terminate_child(pid, false);
                                } else if let Err(e) = signal_child(pid, sig, true) {
                                    warn!("monitor: cannot forward signal {sig}: {e}");
                                }
                            }
                        } else {
                            let _ = self.backchannel.send_parent_message(&ParentMessage::Error(
                                format!("Rejected disallowed signal value: {sig}"),
                            ));
                        }
                    }
                    Ok(MonitorMessage::Edge) => {
                        if self.command_pid.is_none() {
                            debug!("monitor: stop edge received after command exit");
                            registry.set_break(io::Error::from_raw_os_error(0));
                        }
                    }
                    Ok(MonitorMessage::Resume { foreground }) => self.resume_command(foreground),
                    // A frame arrived in parts: the rest comes with the next readable event.
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => {
                        registry.set_break(e);
                    }
                }
            }
        }
    }
}

impl MonitorClosure {
    /// Resume the stopped command once dosr is continued: in the foreground, the pty goes back to
    /// the process group of the command; in the background, the monitor keeps it.
    fn resume_command(&self, foreground: bool) {
        let Some(pid) = self.command_pid else {
            return;
        };
        let pgrp = if foreground {
            self.command_pgrp
        } else {
            self.monitor_pgrp
        };
        debug!("monitor: resuming the command (foreground={foreground})");
        if let Err(e) = self
            .pty_follower
            .as_tty()
            .and_then(|tty| tty.tcsetpgrp(ProcessId::new(pgrp)))
        {
            warn!("monitor: cannot give the pty to process group {pgrp}: {e}");
        }
        // SAFETY: killpg does not access memory, it only sends a signal to the command's group
        unsafe { libc::killpg(pid, libc::SIGCONT) };
    }

    fn handle_signal(&mut self, info: SignalInfo, registry: &mut EventRegistry<Self>) {
        debug!("monitor: got signal {} from pid {}", info.signal, info.pid);
        if info.signal == SIGCHLD {
            if let Some(pid) = self.command_pid {
                let mut status = 0;
                // SAFETY: waitpid only writes the exit status through a pointer to a local integer
                let res =
                    unsafe { libc::waitpid(pid, &raw mut status, libc::WNOHANG | libc::WUNTRACED) };
                if res > 0 {
                    if libc::WIFSTOPPED(status) {
                        let signal = libc::WSTOPSIG(status);
                        debug!("monitor: command stopped with {signal}");
                        // The command may have given the pty to another of its process groups:
                        // that group gets the pty back when the command is resumed.
                        if let Ok(pgrp) = self.pty_follower.as_tty().and_then(|tty| tty.tcgetpgrp())
                            && pgrp.inner() != self.monitor_pgrp
                        {
                            self.command_pgrp = pgrp.inner();
                        }
                        let _ = self
                            .backchannel
                            .send_parent_message(&ParentMessage::CommandStopped(signal));
                        return;
                    }

                    self.command_pid = None;
                    debug!("monitor: command exited with status {status}");
                    let _ = self
                        .backchannel
                        .send_parent_message(&ParentMessage::ExitStatus(status));
                    registry.set_break(io::Error::from_raw_os_error(0));
                }
            }
            return;
        }

        if let Some(pid) = self.command_pid {
            if info.pid > 0 && is_self_terminating(info.pid, pid, self.command_pgrp) {
                trace!("monitor: ignoring self-terminating signal {}", info.signal);
                return;
            }

            if is_forward_signal_allowed(info.signal) {
                debug!("monitor: forwarding signal {}", info.signal);
                if info.signal == libc::SIGALRM {
                    terminate_child(pid, false);
                } else if let Err(e) = signal_child(pid, info.signal, true) {
                    warn!("monitor: cannot forward signal {}: {e}", info.signal);
                }
            }
        }
    }
}

/// Determines if a signal from `signaler_pid` should be considered self-terminating for the command process.
/// A signal is considered self-terminating if it originates from the command process itself or
/// from a process in the same process group.
///
/// The group of the sender is read when the monitor handles the signal: a sender that has already
/// exited and been reaped is not recognised, and the command gets the signal again.
fn is_self_terminating(
    signaler_pid: libc::pid_t,
    command_pid: libc::pid_t,
    command_pgrp: libc::pid_t,
) -> bool {
    if signaler_pid <= 0 {
        return false;
    }

    if signaler_pid == command_pid {
        return true;
    }

    // SAFETY: getpgid does not access memory
    let signaler_pgrp = unsafe { libc::getpgid(signaler_pid) };
    signaler_pgrp == command_pgrp
}

#[allow(clippy::too_many_lines)]
/// # Errors
/// Returns an error if any system call fails during the monitor process execution.
pub fn exec_monitor_process(
    pty_follower: PtyFollower,
    mut command: Command,
    orchestrator: Orchestrator,
    mut backchannel: Backchannel,
    original_set: Option<&libc::sigset_t>,
    ignored: u64,
    foreground: bool,
) -> io::Result<()> {
    debug!("monitor: starting (foreground={foreground})");
    // SAFETY: SIG_IGN does not install any handler code
    unsafe {
        libc::signal(libc::SIGTTIN, libc::SIG_IGN);
        libc::signal(libc::SIGTTOU, libc::SIG_IGN);
    }

    // SAFETY: setsid does not access memory
    if unsafe { libc::setsid() } == -1 {
        return Err(io::Error::last_os_error());
    }

    pty_follower.as_tty()?.make_controlling_terminal()?;
    debug!("monitor: controlling terminal set");

    let f_fd = pty_follower.as_fd().as_raw_fd();
    // SAFETY: the closure runs in the forked child right before exec. The monitor is single-threaded,
    // so the child cannot inherit a lock held by another thread, and the orchestrator steps are
    // written to run in this context (see `Orchestrator::run`).
    unsafe {
        command.pre_exec(move || {
            let ctx = PreExecContext::with_tty(f_fd);
            orchestrator.run(&ctx)
        });
    }

    backchannel.set_nonblocking(false)?;
    loop {
        match backchannel.recv_monitor_message() {
            Ok(MonitorMessage::Edge) => break,
            Ok(msg) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unexpected message before exec handshake: {msg:?}"),
                ));
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => (),
            Err(e) => return Err(e),
        }
    }
    debug!("monitor: received start edge");
    backchannel.set_nonblocking(true)?;

    let (err_reader, mut err_writer) = std::os::unix::net::UnixStream::pair()?;

    // SAFETY: the monitor is single-threaded, so the child cannot inherit a lock held by another thread
    let pid = unsafe { libc::fork() };
    if pid == -1 {
        return Err(io::Error::last_os_error());
    }

    if pid == 0 {
        drop(err_reader); // Close reader end in child

        // the signals that the caller ignores stay ignored, the others get their default action
        give_signals_to_the_command(ignored);

        // Restore signal mask
        let set: libc::sigset_t = original_set.map_or_else(
            || {
                // SAFETY: sigset_t is a plain bitmask, for which all zeroes is a valid value
                let mut tmp = unsafe { std::mem::zeroed::<libc::sigset_t>() };
                // SAFETY: `tmp` is a valid sigset_t
                unsafe { libc::sigemptyset(&raw mut tmp) };
                tmp
            },
            |s| *s,
        );

        // SAFETY: `set` is a valid sigset_t, and the previous mask is not requested
        unsafe {
            libc::sigprocmask(libc::SIG_SETMASK, &raw const set, std::ptr::null_mut());
        }

        // SAFETY: setpgid does not access memory
        let _ = unsafe { libc::setpgid(0, 0) };
        // SAFETY: getpid does not access memory
        let cmd_pid = unsafe { libc::getpid() };

        if foreground {
            // SAFETY: tcgetpgrp does not access memory, the fd is kept open by `pty_follower`
            let pgrp = unsafe { libc::tcgetpgrp(pty_follower.as_fd().as_raw_fd()) };
            if pgrp == cmd_pid {
                debug!("monitor: foreground pgrp confirmed");
            } else {
                warn!(
                    "monitor: foreground pgrp mismatch (expected {cmd_pid}, got {pgrp}), continuing exec"
                );
            }
        }

        let err = command.exec();

        // If we are here, exec failed.
        let err_msg = format!("Failed to exec: {err}");
        let _ = err_writer.write_all(err_msg.as_bytes());

        // SAFETY: _exit does not return and does not run any destructor or atexit handler of the parent
        unsafe { libc::_exit(1) };
    }

    // PARENT (The Monitor)
    drop(err_writer); // Close writer end in parent

    err_reader.set_nonblocking(true)?;

    // SAFETY: setpgid does not access memory
    let _ = unsafe { libc::setpgid(pid, pid) };
    if foreground {
        // SAFETY: tcsetpgrp does not access memory, the fd is kept open by `pty_follower`
        let res = unsafe { libc::tcsetpgrp(pty_follower.as_fd().as_raw_fd(), pid) };
        if res == -1 {
            warn!("monitor: tcsetpgrp failed: {}", io::Error::last_os_error());
        } else {
            debug!("monitor: set foreground pgrp to {pid}");
        }
    }
    debug!("monitor: command pid {pid}");

    // Send PID to Runner
    let _ = backchannel.send_parent_message(&ParentMessage::CommandPid(pid));
    debug!("monitor: sent command pid to parent");

    let mut registry = EventRegistry::new();

    let err_handle =
        registry.register_event(&err_reader, PollEvent::Readable, |_| MonitorEvent::ErrPipe);

    let signal_stream = SignalStream::init()?;
    for &sig in MONITOR_SIGNALS {
        register_signal_handler(sig)?;
    }
    debug!("monitor: signal handlers installed");

    if let Some(set) = original_set {
        // SAFETY: `set` is a valid sigset_t, and the previous mask is not requested
        unsafe {
            libc::sigprocmask(libc::SIG_SETMASK, set, std::ptr::null_mut());
        }
        debug!("monitor: signal mask restored");
    }
    registry.register_event(signal_stream, PollEvent::Readable, |_| MonitorEvent::Signal);
    registry.register_event(&backchannel, PollEvent::Readable, |_| {
        MonitorEvent::Backchannel
    });

    let mut monitor = MonitorClosure {
        command_pid: Some(pid),
        command_pgrp: pid,
        // SAFETY: getpgrp does not access memory
        monitor_pgrp: unsafe { libc::getpgrp() },
        pty_follower, // Keep it alive
        signal_stream,
        backchannel,
        err_reader,
        err_handle,
    };

    // Monitor Loop
    let _ = registry.event_loop(&mut monitor);
    debug!("monitor: event loop exited");

    monitor.backchannel.set_nonblocking(false)?; // Blocking wait
    loop {
        match monitor.backchannel.recv_monitor_message() {
            Ok(MonitorMessage::Edge) => break,
            Ok(_) => {}
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => (),
            Err(ref e) if e.kind() == io::ErrorKind::UnexpectedEof => break, // Parent closed
            Err(_e) => break,                                                // Error
        }
    }
    debug!("monitor: received stop edge or backchannel closed");

    // Restore terminal foreground process group to monitor (prevent SIGHUP to children)
    // This is critical to ensure the next invocation doesn't freeze waiting for foreground pgrp
    // SAFETY: tcsetpgrp does not access memory, the fd is kept open by `monitor.pty_follower`
    let _ = unsafe {
        libc::tcsetpgrp(
            monitor.pty_follower.as_fd().as_raw_fd(),
            monitor.monitor_pgrp,
        )
    };
    debug!(
        "monitor: restored foreground pgrp to monitor ({})",
        monitor.monitor_pgrp
    );

    // Cleanup: the command still runs although the monitor is done (the runner is gone)
    if let Some(pid) = monitor.command_pid {
        terminate_child(pid, true);
        let mut status = 0;
        // SAFETY: waitpid only writes the exit status through a pointer to a local integer
        unsafe { libc::waitpid(pid, &raw mut status, 0) };
    }

    Ok(())
}

#[allow(clippy::undocumented_unsafe_blocks)]
#[cfg(test)]
mod tests {
    use super::is_self_terminating;

    #[test]
    fn self_terminating_true_for_same_pid() {
        let pid = unsafe { libc::getpid() };
        let pgrp = unsafe { libc::getpgrp() };
        assert!(is_self_terminating(pid, pid, pgrp));
    }

    #[test]
    fn self_terminating_true_for_same_pgrp() {
        let pid = unsafe { libc::getpid() };
        let pgrp = unsafe { libc::getpgrp() };
        assert!(is_self_terminating(pid, pid + 1, pgrp));
    }

    #[test]
    fn self_terminating_false_for_other_pgrp() {
        let pid = unsafe { libc::getpid() };
        let pgrp = unsafe { libc::getpgrp() };
        assert!(!is_self_terminating(pid, pid + 1, pgrp + 1));
    }

    #[test]
    fn self_terminating_false_for_non_positive_pid() {
        let pgrp = unsafe { libc::getpgrp() };
        assert!(!is_self_terminating(0, 1, pgrp));
        assert!(!is_self_terminating(-1, 1, pgrp));
    }
}
