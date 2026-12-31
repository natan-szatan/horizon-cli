//! Detached process supervisor for HORIZON game sessions.
//!
//! * `spawn_supervisor` starts `horizon _supervise <spec>` in a new session
//!   (`setsid`, stdio redirected to /dev/null), so closing the terminal or the
//!   CLI never terminates the game.
//! * The supervisor owns the VFS mount, HLOG writer, game child process and a
//!   Unix Domain Socket for IPC.
//! * Process identity is always verified via `/proc/<pid>/stat` start time in
//!   addition to the PID, so PID reuse cannot confuse recovery or stopping.

pub mod client;
pub mod daemon;
pub mod process;

pub use client::{
    list_processes, recover_sessions, spawn_supervisor, stop_process, wait_for_session_state,
    ProcessInfo, StopResult, SupervisorSpec,
};
pub use daemon::{hlog_key_for_store, run_supervisor, SupervisorSpec as DaemonSpec};
pub use process::{
    own_starttime, proc_alive, proc_cmdline, proc_starttime, send_signal_verified,
    verify_process,
};
