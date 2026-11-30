use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::process::{Command, Stdio};

#[cfg(unix)]
use std::os::unix::process::ExitStatusExt;

/// Merges `secrets` into `base` environment key-value pairs.
/// Secrets override any matching pre-existing keys in `base`.
pub fn merge_env<I>(base: I, secrets: &BTreeMap<String, String>) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    let mut merged = Vec::new();
    let mut seen = HashSet::with_capacity(secrets.len());

    for (k, v) in base {
        if let Some(k_str) = k.to_str()
            && let Some(override_val) = secrets.get(k_str)
        {
            if seen.insert(k_str.to_string()) {
                merged.push((k, OsString::from(override_val)));
            }
            continue;
        }
        merged.push((k, v));
    }

    for (k, v) in secrets {
        if !seen.contains(k.as_str()) {
            merged.push((OsString::from(k), OsString::from(v)));
        }
    }

    merged
}

/// Executes `args[0]` with `args[1..]` in a child process, injecting `secrets`
/// into its environment, inheriting stdio, forwarding `SIGINT`/`SIGTERM` on Unix,
/// and returning the child's exit code.
pub fn run(args: &[String], secrets: &BTreeMap<String, String>) -> i32 {
    if args.is_empty() {
        eprintln!("error: no command specified");
        return 1;
    }

    let merged_env = merge_env(std::env::vars_os(), secrets);

    let mut cmd = Command::new(&args[0]);
    cmd.args(&args[1..])
        .env_clear()
        .envs(merged_env)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error starting {:?}: {e}", args[0]);
            return 1;
        }
    };

    #[cfg(unix)]
    let signal_guard = spawn_signal_forwarder(child.id() as libc::pid_t);

    let status = child.wait();

    #[cfg(unix)]
    if let Some(guard) = signal_guard {
        guard.stop();
    }

    match status {
        Ok(s) => exit_status_to_code(s),
        Err(e) => {
            eprintln!("error waiting for {:?}: {e}", args[0]);
            1
        }
    }
}

fn exit_status_to_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    if let Some(sig) = status.signal() {
        return 128 + sig;
    }
    1
}

#[cfg(unix)]
struct SignalForwarder {
    handle: signal_hook::iterator::Handle,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl SignalForwarder {
    fn stop(mut self) {
        self.handle.close();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(unix)]
fn spawn_signal_forwarder(child_pid: libc::pid_t) -> Option<SignalForwarder> {
    use signal_hook::consts::{SIGINT, SIGTERM};
    use signal_hook::iterator::Signals;

    let mut signals = Signals::new([SIGINT, SIGTERM]).ok()?;
    let handle = signals.handle();
    let thread = std::thread::spawn(move || {
        for sig in signals.forever() {
            // SAFETY: `child_pid` is the spawned child process owned by this process.
            unsafe {
                libc::kill(child_pid, sig);
            }
        }
    });

    Some(SignalForwarder {
        handle,
        thread: Some(thread),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_env_overrides_and_does_not_mutate_parent() {
        let key = "AIRGAP_PARENT_CHECK";
        let base = vec![
            (OsString::from("KEEP_ME"), OsString::from("1")),
            (OsString::from("OVERRIDE_ME"), OsString::from("old")),
        ];
        let secrets = BTreeMap::from([
            ("OVERRIDE_ME".into(), "new".into()),
            (key.into(), "child_only".into()),
        ]);

        let merged = merge_env(base, &secrets);
        assert!(merged.contains(&(OsString::from("KEEP_ME"), OsString::from("1"))));
        assert!(merged.contains(&(OsString::from("OVERRIDE_ME"), OsString::from("new"))));
        assert!(!merged.contains(&(OsString::from("OVERRIDE_ME"), OsString::from("old"))));
        assert!(merged.contains(&(OsString::from(key), OsString::from("child_only"))));
        assert!(std::env::var_os(key).is_none());
    }

    #[test]
    fn child_process_receives_injected_env_and_propagates_exit_code() {
        let mut base: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        base.push((
            OsString::from("AIRGAP_OVERRIDE_TEST"),
            OsString::from("old"),
        ));
        let secrets = BTreeMap::from([
            ("AIRGAP_INJECTED_SECRET".into(), "super_secret_42".into()),
            ("AIRGAP_OVERRIDE_TEST".into(), "new_value".into()),
        ]);
        let merged = merge_env(base, &secrets);

        #[cfg(unix)]
        {
            let out = Command::new("sh")
                .args([
                    "-c",
                    r#"printf "%s|%s" "$AIRGAP_INJECTED_SECRET" "$AIRGAP_OVERRIDE_TEST""#,
                ])
                .env_clear()
                .envs(merged)
                .output()
                .expect("sh should execute");
            assert!(out.status.success());
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                "super_secret_42|new_value"
            );

            let code = run(
                &["sh".into(), "-c".into(), "exit 42".into()],
                &BTreeMap::new(),
            );
            assert_eq!(code, 42);
        }

        #[cfg(windows)]
        {
            let out = Command::new("cmd")
                .args([
                    "/C",
                    "echo %AIRGAP_INJECTED_SECRET%^|%AIRGAP_OVERRIDE_TEST%",
                ])
                .env_clear()
                .envs(merged)
                .output()
                .expect("cmd should execute");
            assert!(out.status.success(), "cmd failed: {out:?}");
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                "super_secret_42|new_value"
            );

            let code = run(
                &["cmd".into(), "/C".into(), "exit 42".into()],
                &BTreeMap::new(),
            );
            assert_eq!(code, 42);
        }
    }
}
