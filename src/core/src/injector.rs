use crate::config::ZynxConfigs;
#[cfg(not(feature = "standalone"))]
use crate::daemon;
use crate::injector::circuit_breaker::{CircuitBreaker, Reason};
use crate::injector::context::ZynxContext;
use crate::monitor::{self, Message, Monitor};
use anyhow::{Context, Result, bail};
use app::zygote::ZYGOTE_NAME;
use app::zygote::{InjectionFailure, ZygoteTracer};
use log::{error, info};
use nix::errno::Errno;
use nix::sys::signal::{self, Signal};
use nix::unistd;
use nix::unistd::Pid;
use nix::unistd::SysconfVar;
use once_cell::sync::Lazy;
use procfs::process::Process;
use std::sync::Arc;
use std::time::Instant;
use tokio::task::{JoinError, JoinSet};

mod app;
mod asm;
mod bridge;
mod circuit_breaker;
mod context;
mod misc;
mod process;

pub static PAGE_SIZE: Lazy<usize> =
    Lazy::new(|| unistd::sysconf(SysconfVar::PAGE_SIZE).unwrap().unwrap() as _);

fn resume_process(event: &Message) {
    let pid = match event {
        Message::PathMatches(pid, _) | Message::NameMatches(pid, _) | Message::ZygoteFork(pid) => {
            *pid
        }
        Message::ZygoteCrashed(_) => return,
    };

    match signal::kill(pid, Signal::SIGCONT) {
        Ok(()) | Err(Errno::ESRCH) => {}
        Err(error) => error!("failed to resume intercepted process {pid}: {error:#}"),
    }
}

fn handle_event(
    context: &Arc<ZynxContext>,
    tracer: &mut Option<ZygoteTracer>,
    breaker: &mut CircuitBreaker,
    injections: &mut JoinSet<Result<(), InjectionFailure>>,
    event: &Message,
) -> Result<Option<Reason>> {
    match event {
        Message::PathMatches(..) => {
            // Todo:
            Ok(None)
        }
        Message::NameMatches(pid, name) => {
            if name == ZYGOTE_NAME {
                process::spin_wait_stop(*pid)?;

                let args = Process::new(pid.as_raw())?.cmdline()?;

                if args.iter().any(|arg| arg == "--start-system-server") {
                    if let Some(reason) = breaker.report_zygote_started(*pid, Instant::now()) {
                        resume_process(event);
                        return Ok(Some(reason));
                    }

                    *tracer = Some(ZygoteTracer::create(context.clone(), *pid)?);

                    return Ok(None);
                }

                info!("found `{ZYGOTE_NAME}` without system server argument: {pid} -> {args:?}");
            }

            Ok(None)
        }
        Message::ZygoteFork(pid) => {
            let tracer = tracer.as_ref().context("zygote tracer not initialized")?;
            tracer.on_fork(*pid, injections);
            Ok(None)
        }
        Message::ZygoteCrashed(_) => {
            tracer.take();
            Ok(None)
        }
    }
}

fn handle_injection_result(
    result: Result<Result<(), InjectionFailure>, JoinError>,
) -> Option<(Pid, Instant)> {
    match result {
        Ok(Ok(())) => None,
        Ok(Err(failure)) => {
            error!(
                "embryo {} injection failed: {:#}",
                failure.pid, failure.error
            );
            Some((failure.pid, failure.at))
        }
        Err(error) => {
            error!("injection task failed: {error:#}");
            None
        }
    }
}

async fn shutdown(
    monitor: &Monitor,
    tracer: &mut Option<ZygoteTracer>,
    injections: &mut JoinSet<Result<(), InjectionFailure>>,
) {
    for event in monitor.stop().await {
        resume_process(&event);
    }

    tracer.take();

    while let Some(result) = injections.join_next().await {
        handle_injection_result(result);
    }
}

async fn event_loop(
    context: Arc<ZynxContext>,
    mut tracer: Option<ZygoteTracer>,
    exit_on_zygote_exit: bool,
) -> Result<()> {
    let monitor = Monitor::instance();
    let mut breaker = CircuitBreaker::default();
    let mut injections = JoinSet::new();

    let result = loop {
        let reason = tokio::select! {
            Some(result) = injections.join_next() => {
                handle_injection_result(result)
                    .and_then(|(pid, at)| breaker.report_embryo_failed(pid, at, Instant::now()))
            },
            event = monitor.recv_msg() => {
                let Some(event) = event else {
                    break Err(anyhow::anyhow!("monitor exited unexpectedly"));
                };

                if exit_on_zygote_exit && matches!(event, Message::ZygoteCrashed(_)) {
                    info!("zygote process exited, shutting down");
                    break Ok(());
                }

                handle_event(&context, &mut tracer, &mut breaker, &mut injections, &event)
                    .unwrap_or_else(|error| {
                        error!("error while handling event {event:?}: {error:#}");
                        None
                    })
            }
        };

        if let Some(reason) = reason {
            error!("injection limit reached, shutting down: {reason}");
            break Ok(());
        }
    };

    shutdown(monitor, &mut tracer, &mut injections).await;
    result
}

pub async fn run(config: ZynxConfigs) -> Result<()> {
    let monitor_config = monitor::Config {
        target_paths: vec![],
        target_names: vec![ZYGOTE_NAME.into()],
    };

    let context = Arc::new(ZynxContext::new(&config).await?);

    Monitor::init(monitor_config)?;
    #[cfg(not(feature = "standalone"))]
    daemon::notify_started();

    event_loop(context, None, false).await
}

#[cfg(feature = "standalone")]
pub async fn attach_zygote(pid: i32, config: ZynxConfigs) -> Result<()> {
    let pid = Pid::from_raw(pid);

    // verify that the process is actually zygote64
    let proc = Process::new(pid.as_raw())?;
    let cmdline = proc.cmdline()?;

    if !cmdline.iter().any(|arg| arg == ZYGOTE_NAME) {
        bail!("process {pid} is not zygote64 (cmdline = {cmdline:?})");
    }

    let monitor_config = monitor::Config {
        target_paths: vec![],
        target_names: vec![ZYGOTE_NAME.into()],
    };

    let context = Arc::new(ZynxContext::new(&config).await?);

    Monitor::init(monitor_config)?;

    let tracer = ZygoteTracer::create_attach(context.clone(), pid)?;

    event_loop(context, Some(tracer), true).await
}
