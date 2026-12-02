use crate::config::ZynxConfigs;
#[cfg(not(feature = "standalone"))]
use crate::daemon;
use crate::injector::context::ZynxContext;
use crate::monitor::{self, Message, Monitor};
use anyhow::{Context, Result, bail};
use app::zygote::ZYGOTE_NAME;
use app::zygote::ZygoteTracer;
use log::{error, info};
use nix::unistd;
#[cfg(feature = "standalone")]
use nix::unistd::Pid;
use nix::unistd::SysconfVar;
use once_cell::sync::Lazy;
use procfs::process::Process;
use std::sync::Arc;

mod app;
mod asm;
mod bridge;
mod context;
mod misc;
mod process;

pub static PAGE_SIZE: Lazy<usize> =
    Lazy::new(|| unistd::sysconf(SysconfVar::PAGE_SIZE).unwrap().unwrap() as _);

fn handle_event(
    context: &Arc<ZynxContext>,
    tracer: &mut Option<ZygoteTracer>,
    event: &Message,
) -> Result<()> {
    match event {
        Message::PathMatches(pid, path) => {
            // Todo:
            Ok(())
        }
        Message::NameMatches(pid, name) => {
            if name == ZYGOTE_NAME {
                process::spin_wait_stop(*pid)?;

                let args = Process::new(pid.as_raw())?.cmdline()?;

                if args.iter().any(|arg| arg == "--start-system-server") {
                    *tracer = Some(ZygoteTracer::create(context.clone(), *pid)?);

                    return Ok(());
                }

                info!("found `{ZYGOTE_NAME}` without system server argument: {pid} -> {args:?}")
            }

            // Todo:
            Ok(())
        }
        Message::ZygoteFork(pid) => {
            tracer
                .as_ref()
                .context("zygote tracer not initialized")?
                .on_fork(*pid);

            Ok(())
        }
        Message::ZygoteCrashed(_pid) => {
            tracer.take();
            Ok(())
        }
    }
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

    let monitor = Monitor::instance();
    let mut tracer = None;

    while let Some(event) = monitor.recv_msg().await {
        if let Err(err) = handle_event(&context, &mut tracer, &event) {
            error!("error while handling event {event:?}: {err:?}");
        }
    }

    bail!("monitor exited unexpectedly");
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

    let mut tracer = Some(ZygoteTracer::create_attach(context.clone(), pid)?);
    let monitor = Monitor::instance();

    while let Some(event) = monitor.recv_msg().await {
        match &event {
            Message::ZygoteCrashed(_) => {
                info!("zygote process exited, shutting down");
                return Ok(());
            }
            _ => {
                if let Err(err) = handle_event(&context, &mut tracer, &event) {
                    error!("error while handling event {event:?}: {err:?}");
                }
            }
        }
    }

    bail!("monitor exited unexpectedly");
}
