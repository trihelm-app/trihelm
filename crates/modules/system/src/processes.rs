//! Process sorting/filtering and safe signal delivery.

use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;
use trihelm_protocol::{
    ERR_CONFLICT, ERR_FORBIDDEN, ERR_NOT_FOUND, ProcessInfo, ProcessesRequest, RpcError,
};

/// Map a signal name to a nix signal. Only a small allowlist is accepted.
pub fn parse_signal(name: &str) -> Result<Signal, RpcError> {
    match name.trim().to_ascii_uppercase().as_str() {
        "SIGTERM" | "TERM" | "15" => Ok(Signal::SIGTERM),
        "SIGKILL" | "KILL" | "9" => Ok(Signal::SIGKILL),
        "SIGHUP" | "HUP" | "1" => Ok(Signal::SIGHUP),
        "SIGINT" | "INT" | "2" => Ok(Signal::SIGINT),
        "SIGUSR1" | "USR1" | "10" => Ok(Signal::SIGUSR1),
        other => Err(RpcError::invalid_params(format!(
            "недопустимый сигнал: {other}"
        ))),
    }
}

/// Read the start time (field 22 of `/proc/<pid>/stat`) to detect PID reuse.
pub fn read_start_time(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let close = stat.rfind(')')?;
    let rest: Vec<&str> = stat[close + 1..].split_whitespace().collect();
    rest.get(19).and_then(|v| v.parse::<u64>().ok())
}

/// Send a signal to a process after verifying its start time (PID reuse guard).
pub fn send_signal(pid: u32, start_time: u64, signal_name: &str) -> Result<String, RpcError> {
    let sig = parse_signal(signal_name)?;
    let actual_start =
        read_start_time(pid).ok_or_else(|| RpcError::new(ERR_NOT_FOUND, "Процесс не найден"))?;
    if actual_start != start_time {
        return Err(RpcError::new(
            ERR_CONFLICT,
            "PID уже принадлежит другому процессу",
        ));
    }
    match kill(Pid::from_raw(pid as i32), sig) {
        Ok(()) => Ok(match sig {
            Signal::SIGTERM => "SIGTERM",
            Signal::SIGKILL => "SIGKILL",
            Signal::SIGHUP => "SIGHUP",
            Signal::SIGINT => "SIGINT",
            Signal::SIGUSR1 => "SIGUSR1",
            _ => "SIG",
        }
        .into()),
        Err(nix::errno::Errno::EPERM) => Err(RpcError::new(
            ERR_FORBIDDEN,
            "Недостаточно прав для сигнала этому процессу",
        )),
        Err(nix::errno::Errno::ESRCH) => {
            Err(RpcError::new(ERR_NOT_FOUND, "Процесс уже завершился"))
        }
        Err(e) => Err(RpcError::internal(format!("kill: {e}"))),
    }
}

/// Sort and filter a process list according to `ProcessesRequest`.
pub fn sort_filter(mut procs: Vec<ProcessInfo>, req: &ProcessesRequest) -> Vec<ProcessInfo> {
    let filter = req.filter.trim().to_lowercase();
    if !filter.is_empty() {
        procs.retain(|p| {
            p.name.to_lowercase().contains(&filter)
                || p.cmd.to_lowercase().contains(&filter)
                || p.user.to_lowercase().contains(&filter)
                || p.pid.to_string() == filter
        });
    }
    match req.sort.as_str() {
        "mem" | "rss" => {
            procs.sort_by(|a, b| b.rss_bytes.cmp(&a.rss_bytes).then(a.pid.cmp(&b.pid)))
        }
        "pid" => procs.sort_by_key(|p| p.pid),
        "name" => procs.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then(a.pid.cmp(&b.pid))
        }),
        _ => procs.sort_by(|a, b| {
            b.cpu_pct
                .partial_cmp(&a.cpu_pct)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.pid.cmp(&b.pid))
        }),
    }
    let limit = req.limit.clamp(1, 1000) as usize;
    procs.truncate(limit);
    procs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pid: u32, name: &str, cpu: f32, rss: u64, user: &str) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: name.into(),
            cmd: format!("/usr/bin/{name} --flag"),
            cpu_pct: cpu,
            rss_bytes: rss,
            user: user.into(),
            ..Default::default()
        }
    }

    #[test]
    fn sorts_by_cpu_mem_pid_and_filters() {
        let list = vec![
            p(1, "alpha", 5.0, 100, "root"),
            p(2, "beta", 50.0, 200, "admin"),
            p(3, "gamma", 10.0, 300, "admin"),
        ];
        let req = |sort: &str, filter: &str| ProcessesRequest {
            sort: sort.into(),
            limit: 10,
            filter: filter.into(),
        };
        let cpu = sort_filter(list.clone(), &req("cpu", ""));
        assert_eq!(cpu.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![2, 3, 1]);
        let mem = sort_filter(list.clone(), &req("mem", ""));
        assert_eq!(mem.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![3, 2, 1]);
        let pid = sort_filter(list.clone(), &req("pid", ""));
        assert_eq!(pid.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![1, 2, 3]);
        let filtered = sort_filter(list.clone(), &req("cpu", "ADMIN"));
        assert_eq!(
            filtered.iter().map(|p| p.pid).collect::<Vec<_>>(),
            vec![2, 3]
        );
        let by_pid = sort_filter(list.clone(), &req("cpu", "3"));
        assert_eq!(by_pid.iter().map(|p| p.pid).collect::<Vec<_>>(), vec![3]);
        let limited = sort_filter(
            list,
            &ProcessesRequest {
                sort: "cpu".into(),
                limit: 1,
                filter: String::new(),
            },
        );
        assert_eq!(limited.len(), 1);
    }

    #[test]
    fn signal_allowlist() {
        assert!(parse_signal("SIGTERM").is_ok());
        assert!(parse_signal("sigkill").is_ok());
        assert!(parse_signal("9").is_ok());
        assert!(parse_signal("SIGSTOP").is_err());
        assert!(parse_signal("SIGSEGV").is_err());
    }

    #[test]
    fn signal_self_with_valid_and_invalid_start_time() {
        let pid = std::process::id();
        let start = read_start_time(pid).expect("own /proc stat readable");
        // Wrong start time is rejected as PID reuse.
        let err = send_signal(pid, start + 1, "SIGUSR1").unwrap_err();
        assert_eq!(err.code, ERR_CONFLICT);
        // Nonexistent PID.
        let err = send_signal(4_000_000, 1, "SIGTERM").unwrap_err();
        assert_eq!(err.code, ERR_NOT_FOUND);
        // Sending SIGUSR1 to self would terminate the test runner (default action), so only check validation
        // via a child process instead.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let cpid = child.id();
        let cstart = read_start_time(cpid).unwrap();
        let sent = send_signal(cpid, cstart, "SIGTERM").unwrap();
        assert_eq!(sent, "SIGTERM");
        let status = child.wait().unwrap();
        assert!(!status.success());
    }
}
