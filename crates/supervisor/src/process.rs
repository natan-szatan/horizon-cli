use std::fs;

/// Start time of a process in clock ticks since boot (field 22 of
/// `/proc/<pid>/stat`). Together with the PID this uniquely identifies a
/// process instance and defeats PID reuse.
pub fn proc_starttime(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.rfind(')')?;
    let rest = stat.get(close + 2..)?;
    // After "comm)" the fields start at field 3 (state); starttime is field 22.
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let starttime = fields.get(19)?;
    starttime.parse::<u64>().ok()
}

pub fn own_starttime() -> Option<u64> {
    proc_starttime(std::process::id())
}

/// Single-letter process state from `/proc/<pid>/stat` (R, S, D, Z, X, ...).
pub fn proc_state(pid: u32) -> Option<char> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.rfind(')')?;
    stat.get(close + 2..)?.chars().next()
}

pub fn proc_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // Zombies/dead processes still answer kill(pid, 0) with success but are not alive.
    match proc_state(pid) {
        None => return false,
        Some('Z') | Some('X') | Some('x') => return false,
        Some(_) => {}
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    matches!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM)
    )
}

pub fn proc_cmdline(pid: u32) -> Vec<String> {
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|bytes| {
            bytes
                .split(|b| *b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Verify that `pid` is alive AND is the exact process instance that started at
/// `starttime`.
pub fn verify_process(pid: u32, starttime: u64) -> bool {
    proc_alive(pid) && proc_starttime(pid) == Some(starttime)
}

/// Send a signal only if the process identity still matches `starttime`.
pub fn send_signal_verified(pid: u32, starttime: u64, sig: i32) -> bool {
    if !verify_process(pid, starttime) {
        return false;
    }
    let rc = unsafe { libc::kill(pid as libc::pid_t, sig as libc::c_int) };
    rc == 0
}
