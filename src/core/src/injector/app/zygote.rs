use crate::injector::app::embryo::EmbryoInjector;
use crate::injector::context::ZynxContext;
use crate::injector::process;
use crate::monitor::Monitor;
use anyhow::{Context, Result, bail};
use log::{debug, error, info};
use nix::fcntl;
use nix::sys::signal;
use nix::sys::signal::Signal;
use nix::unistd::Pid;
use procfs::process::{MMPermissions, MMapPath, MemoryMap, MemoryMaps, Process};
use ptrace_kit::RemoteAddress;
use scopeguard::defer;
use std::sync::Arc;
use std::time::Instant;
use tokio::task::JoinSet;

pub const ZYGOTE_NAME: &str = "zygote64";

#[derive(Clone)]
pub struct ZygoteMaps(Arc<MemoryMaps>);

impl ZygoteMaps {
    pub fn parse(pid: Pid) -> Result<Self> {
        Ok(Self(Arc::new(Process::new(pid.as_raw())?.maps()?)))
    }

    pub fn find_vma(&self, addr: RemoteAddress) -> Option<&MemoryMap> {
        let addr = addr as u64;

        self.0
            .iter()
            .find(|vma| vma.address.0 <= addr && vma.address.1 > addr)
    }

    pub fn find_library_base(&self, path: &str) -> Option<RemoteAddress> {
        let realpath = fcntl::readlink(path);
        let realpath = realpath
            .as_ref()
            .map(|it| it.to_string_lossy())
            .unwrap_or(path.into());

        self.0.iter().find_map(|vma| {
            if let MMapPath::Path(path) = &vma.pathname
                && path.to_string_lossy() == realpath
            {
                Some(vma.address.0 as RemoteAddress)
            } else {
                None
            }
        })
    }

    pub fn find_library_base_by_name(&self, name: &str) -> Option<RemoteAddress> {
        let suffix = format!("/{name}.so");

        self.0.iter().find_map(|vma| {
            if let MMapPath::Path(path) = &vma.pathname
                && path.to_string_lossy().ends_with(&suffix)
            {
                Some(vma.address.0 as RemoteAddress)
            } else {
                None
            }
        })
    }
}

////////////////////////////////////////////////////////////////////////////////////////////////////

#[derive(Debug)]
pub struct InjectionFailure {
    pub pid: Pid,
    pub at: Instant,
    pub error: anyhow::Error,
}

pub struct ZygoteTracer {
    context: Arc<ZynxContext>,
    maps: ZygoteMaps,
    specialize_fn: RemoteAddress,
}

impl ZygoteTracer {
    pub fn create(context: Arc<ZynxContext>, pid: Pid) -> Result<Self> {
        info!("found zygote process: {pid}");

        defer! {
            if let Err(error) = signal::kill(pid, Signal::SIGCONT) {
                error!("failed to resume zygote {pid}: {error}");
            }
        }

        let maps = ZygoteMaps::parse(pid)?;
        let library_base = maps
            .find_library_base(context.specialize_abi.lib)
            .context("SpecializeCommon: failed to find libandroid_runtime.so base address")?;

        let sc_addr = library_base + context.specialize_abi.sym.addr;
        let Some(sc_vma) = maps.find_vma(sc_addr) else {
            bail!("SpecializeCommon: memory region not found")
        };

        if (sc_vma.perms & MMPermissions::EXECUTE) == MMPermissions::empty() {
            bail!("SpecializeCommon: memory region is not executable")
        }

        if !matches!(sc_vma.pathname, MMapPath::Path(_)) {
            bail!("SpecializeCommon: memory region is not mapped from file")
        }

        info!("SpecializeCommon vma: {sc_vma:?}, addr: {sc_addr}");

        Monitor::instance().attach_zygote(pid.as_raw())?;

        Ok(Self {
            context,
            specialize_fn: sc_addr,
            maps,
        })
    }

    #[cfg(feature = "standalone")]
    pub fn create_attach(context: Arc<ZynxContext>, pid: Pid) -> Result<Self> {
        info!("attaching to running zygote process: {pid}");

        // stop zygote to prevent state changes during maps parsing
        signal::kill(pid, Signal::SIGSTOP)?;

        defer! {
            if let Err(error) = signal::kill(pid, Signal::SIGCONT) {
                error!("failed to resume zygote {pid}: {error}");
            }
        }

        let maps = ZygoteMaps::parse(pid)?;
        let library_base = maps
            .find_library_base(context.specialize_abi.lib)
            .context("SpecializeCommon: failed to find libandroid_runtime.so base address")?;

        let sc_addr = library_base + context.specialize_abi.sym.addr;
        let Some(sc_vma) = maps.find_vma(sc_addr) else {
            bail!("SpecializeCommon: memory region not found")
        };

        if (sc_vma.perms & MMPermissions::EXECUTE) == MMPermissions::empty() {
            bail!("SpecializeCommon: memory region is not executable")
        }

        if !matches!(sc_vma.pathname, MMapPath::Path(_)) {
            bail!("SpecializeCommon: memory region is not mapped from file")
        }

        info!("SpecializeCommon vma: {sc_vma:?}, addr: {sc_addr}");

        Monitor::instance().attach_zygote(pid.as_raw())?;

        Ok(Self {
            context,
            specialize_fn: sc_addr,
            maps,
        })
    }

    pub fn on_fork(&self, pid: Pid, injections: &mut JoinSet<Result<(), InjectionFailure>>) {
        let specialize_fn = self.specialize_fn;
        let maps = self.maps.clone();
        let context = self.context.clone();

        injections.spawn_blocking(move || {
            let start = Instant::now();

            let result = EmbryoInjector::new(context, pid, maps, specialize_fn)
                .and_then(EmbryoInjector::start)
                .map_err(|error| {
                    let failure = InjectionFailure {
                        pid,
                        at: Instant::now(),
                        error,
                    };

                    if let Err(error) = process::terminate(pid) {
                        error!("failed to terminate embryo {pid}: {error:#}");
                    }

                    failure
                });

            let elapsed = start.elapsed();

            debug!("embryo {pid} check/injection completed in {elapsed:.2?}");

            result
        });
    }
}
