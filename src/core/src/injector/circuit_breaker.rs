use nix::unistd::Pid;
use std::collections::VecDeque;
use std::fmt;
use std::time::{Duration, Instant};

const ZYGOTE_WINDOW: Duration = Duration::from_secs(5 * 60);
const ZYGOTE_LIMIT: usize = 3;
const EMBRYO_WINDOW: Duration = Duration::from_secs(2 * 60);
const EMBRYO_LIMIT: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    ZygoteRestarts,
    EmbryoFailures,
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZygoteRestarts => write!(
                f,
                "{ZYGOTE_LIMIT} zygote restarts within {}s",
                ZYGOTE_WINDOW.as_secs()
            ),
            Self::EmbryoFailures => write!(
                f,
                "{EMBRYO_LIMIT} distinct embryo failures within {}s",
                EMBRYO_WINDOW.as_secs()
            ),
        }
    }
}

#[derive(Default)]
pub struct CircuitBreaker {
    last_zygote: Option<Pid>,
    restarts: VecDeque<(Pid, Instant)>,
    failures: VecDeque<(Pid, Instant)>,
}

fn record_event(
    events: &mut VecDeque<(Pid, Instant)>,
    event: (Pid, Instant),
    now: Instant,
    window: Duration,
) -> usize {
    events.retain(|(_, at)| now.duration_since(*at) < window);

    if now.duration_since(event.1) < window && !events.iter().any(|(pid, _)| *pid == event.0) {
        events.push_back(event);
    }

    events.len()
}

impl CircuitBreaker {
    pub fn report_zygote_started(&mut self, pid: Pid, now: Instant) -> Option<Reason> {
        if self.last_zygote == Some(pid) {
            return None;
        }

        let previous = self.last_zygote.replace(pid);

        if previous.is_some()
            && record_event(&mut self.restarts, (pid, now), now, ZYGOTE_WINDOW) >= ZYGOTE_LIMIT
        {
            return Some(Reason::ZygoteRestarts);
        }

        None
    }

    pub fn report_embryo_failed(&mut self, pid: Pid, at: Instant, now: Instant) -> Option<Reason> {
        if record_event(&mut self.failures, (pid, at), now, EMBRYO_WINDOW) >= EMBRYO_LIMIT {
            return Some(Reason::EmbryoFailures);
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triggers_on_three_restarts_and_excludes_first_start_and_duplicates() {
        let mut breaker = CircuitBreaker::default();
        let now = Instant::now();
        assert_eq!(breaker.report_zygote_started(Pid::from_raw(1), now), None);
        assert_eq!(breaker.report_zygote_started(Pid::from_raw(1), now), None);
        assert_eq!(
            breaker.report_zygote_started(Pid::from_raw(2), now + Duration::from_secs(10)),
            None
        );
        assert_eq!(
            breaker.report_zygote_started(Pid::from_raw(3), now + Duration::from_secs(100)),
            None
        );
        assert_eq!(
            breaker.report_zygote_started(Pid::from_raw(4), now + Duration::from_secs(299)),
            Some(Reason::ZygoteRestarts)
        );
    }

    #[test]
    fn expires_events_at_window_boundary_and_requires_distinct_failed_pids() {
        let now = Instant::now();
        let mut events = VecDeque::new();
        assert_eq!(
            record_event(&mut events, (Pid::from_raw(1), now), now, EMBRYO_WINDOW),
            1
        );
        assert_eq!(
            record_event(
                &mut events,
                (Pid::from_raw(1), now + Duration::from_secs(59)),
                now + Duration::from_secs(59),
                EMBRYO_WINDOW
            ),
            1
        );
        assert_eq!(
            record_event(
                &mut events,
                (Pid::from_raw(2), now + EMBRYO_WINDOW),
                now + EMBRYO_WINDOW,
                EMBRYO_WINDOW
            ),
            1
        );
        assert_eq!(events.front().unwrap().0, Pid::from_raw(2));

        let mut breaker = CircuitBreaker::default();
        for pid in 1..5 {
            assert_eq!(breaker.report_embryo_failed(Pid::from_raw(pid), now, now), None);
        }
        assert_eq!(breaker.report_embryo_failed(Pid::from_raw(1), now, now), None);
        assert_eq!(
            breaker.report_embryo_failed(
                Pid::from_raw(5),
                now + Duration::from_secs(59),
                now + Duration::from_secs(59)
            ),
            Some(Reason::EmbryoFailures)
        );
    }

    #[test]
    fn spaced_restarts_do_not_accumulate_across_windows() {
        let mut breaker = CircuitBreaker::default();
        let now = Instant::now();
        for pid in 1..=10 {
            assert_eq!(
                breaker.report_zygote_started(Pid::from_raw(pid), now + ZYGOTE_WINDOW * pid as u32),
                None
            );
        }
    }
}

#[cfg(test)]
mod kernel_tests {
    use super::*;
    use crate::injector::shutdown;
    use crate::monitor::{self, Monitor};
    use nix::errno::Errno;
    use nix::libc;
    use nix::sys::signal::{self, Signal};
    use nix::sys::wait::{self, WaitPidFlag, WaitStatus};
    use std::thread;
    use std::time::Duration;

    struct Child(Pid);

    impl Child {
        fn fork() -> Self {
            // The child only uses async-signal-safe calls and never returns to Rust.
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                unsafe {
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                    let mask: u64 = 0;
                    libc::syscall(libc::SYS_rt_sigprocmask, libc::SIG_UNBLOCK, &mask, 0, 8);
                    libc::_exit(0);
                }
            }
            assert!(pid > 0);
            Self(Pid::from_raw(pid))
        }

        fn wait_for(&self, stopped: bool) {
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                let state =
                    wait::waitpid(self.0, Some(WaitPidFlag::WNOHANG | WaitPidFlag::WUNTRACED))
                        .unwrap();
                match state {
                    WaitStatus::Stopped(_, Signal::SIGSTOP) if stopped => return,
                    WaitStatus::Exited(_, 0) if !stopped => return,
                    WaitStatus::StillAlive => {}
                    other => panic!("unexpected child state: {other:?}"),
                }
                assert!(
                    Instant::now() < deadline,
                    "child {} did not reach stopped={stopped}",
                    self.0
                );
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    impl Drop for Child {
        fn drop(&mut self) {
            let _ = signal::kill(self.0, Signal::SIGKILL);
            while let Err(Errno::EINTR) = wait::waitpid(self.0, None) {}
        }
    }

    #[tokio::test]
    async fn shutdown_releases_targets_waits_for_tasks_and_detaches_monitor() {
        assert!(
            nix::unistd::Uid::effective().is_root(),
            "run BPF tests as root"
        );
        Monitor::init(monitor::Config {
            target_paths: vec![],
            target_names: vec![],
        })
        .unwrap();
        let monitor = Monitor::instance();
        monitor
            .attach_zygote(nix::unistd::gettid().as_raw())
            .unwrap();
        let queued: Vec<_> = (0..3).map(|_| Child::fork()).collect();
        for child in &queued {
            child.wait_for(true);
        }
        let racing: Vec<_> = (0..16).map(|_| Child::fork()).collect();
        let mut breaker = CircuitBreaker::default();
        let mut reason = None;
        for pid in 1..=5 {
            reason = breaker.report_embryo_failed(Pid::from_raw(pid), Instant::now(), Instant::now());
        }
        assert_eq!(reason, Some(Reason::EmbryoFailures));
        let finished = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let completed = finished.clone();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn_blocking(move || {
            thread::sleep(Duration::from_millis(30));
            completed.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        });
        shutdown(monitor, &mut None, &mut tasks).await;
        assert!(finished.load(std::sync::atomic::Ordering::SeqCst));
        assert!(tasks.is_empty());
        for child in queued.iter().chain(&racing) {
            child.wait_for(false);
        }
        for _ in 0..3 {
            Child::fork().wait_for(false);
        }
    }
}
