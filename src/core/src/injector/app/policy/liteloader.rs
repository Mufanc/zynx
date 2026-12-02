use crate::android::inotify::AsyncInotify;
use crate::injector::app::policy::{Action, PolicyDecision, PolicyProvider, ProcessInfo};
use crate::misc::create_sealed_memfd;
use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use log::{debug, error, info, warn};
use notify::EventKindMask;
use once_cell::sync::Lazy;
use regex_lite::Regex;
use std::collections::HashMap;
use std::fmt::Debug;
use std::fs;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use std::{fmt, path::Path};
use tokio::{task, time};
use zynx_bridge_shared::action::ActionData;

#[derive(Debug, Clone)]
enum LibraryKind {
    Native,
    Java,
}

static LITE_LIBRARIES_DIR: Lazy<PathBuf> = Lazy::new(|| "/data/adb/zynx/liteloader".into());
static LITE_LIBRARY_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^(.+)@(.+)\.(so|dex)$").unwrap());

type Libraries = HashMap<String, Vec<CachedLibraryEntry>>;
type SharedLibraries = Arc<ArcSwap<Libraries>>;

#[derive(Clone)]
struct CachedLibraryEntry {
    mtime: SystemTime,
    path: PathBuf,
    fd: Arc<OwnedFd>,
    kind: LibraryKind,
}

impl Debug for CachedLibraryEntry {
    fn fmt(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.debug_struct("CachedLibEntry")
            .field("path", &self.path)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

fn find_cached_entry<'a>(libs: &'a Libraries, path: &Path) -> Option<&'a CachedLibraryEntry> {
    libs.values().flatten().find(|entry| entry.path == path)
}

fn reload_libs(prev_libs: &Libraries) -> Result<Libraries> {
    let mut libs: Libraries = HashMap::new();
    let mut loaded = 0usize;
    let mut reused = 0usize;

    for entry in LITE_LIBRARIES_DIR.read_dir()?.flatten() {
        let path = entry.path();
        let file_name = match path.file_name().and_then(|n| n.to_str()) {
            Some(name) => name,
            None => continue,
        };

        let (package_name, library_name, extension) = match LITE_LIBRARY_REGEX.captures(file_name) {
            Some(caps) => (
                caps.get(1).unwrap().as_str().to_string(),
                caps.get(2).unwrap().as_str().to_string(),
                caps.get(3).unwrap().as_str(),
            ),
            None => {
                warn!("skipping file with invalid name: {file_name}");
                continue;
            }
        };

        let current_mtime = match fs::metadata(&path).and_then(|m| m.modified()) {
            Ok(t) => t,
            Err(err) => {
                warn!("failed to get mtime for {}: {err}", path.display());
                continue;
            }
        };

        let cached_entry = match find_cached_entry(prev_libs, &path) {
            Some(prev_entry) if prev_entry.mtime == current_mtime => {
                debug!("reusing cached: {}", path.display());
                reused += 1;
                prev_entry.clone()
            }
            _ => {
                info!("loading: {}", path.display());
                loaded += 1;

                let name = format!("zynx_liteloader::{library_name}");
                let fd = create_sealed_memfd(&name, &fs::read(&path)?)?;

                let kind = match extension {
                    "so" => LibraryKind::Native,
                    "dex" => LibraryKind::Java,
                    _ => unreachable!(),
                };

                CachedLibraryEntry {
                    mtime: current_mtime,
                    path: path.clone(),
                    fd: Arc::new(fd),
                    kind,
                }
            }
        };

        libs.entry(package_name).or_default().push(cached_entry);
    }

    info!("reload complete: {loaded} loaded, {reused} reused");

    Ok(libs)
}

#[derive(Default)]
pub struct LiteLoaderPolicyProvider {
    libs: SharedLibraries,
}

impl LiteLoaderPolicyProvider {
    fn reload_libs(libs: SharedLibraries) {
        let prev_libs = libs.load_full();

        match reload_libs(&prev_libs) {
            Ok(map) => {
                libs.store(Arc::new(map));
            }
            Err(err) => {
                warn!("failed to reload library list: {err:?}, keeping old data");
            }
        }
    }

    async fn watch_loop(mut inotify: AsyncInotify, libs: SharedLibraries) -> Result<()> {
        const DEBOUNCE: Duration = Duration::from_millis(200);

        loop {
            inotify.wait().await?;

            loop {
                tokio::select! {
                    result = inotify.wait() => {
                        result?;
                    }
                    _ = time::sleep(DEBOUNCE) => {
                        break;
                    }
                }
            }

            task::block_in_place(|| Self::reload_libs(libs.clone()))
        }
    }
}

#[async_trait]
impl PolicyProvider for LiteLoaderPolicyProvider {
    async fn init(&self) -> Result<()> {
        match fs::metadata(&*LITE_LIBRARIES_DIR) {
            Ok(meta) => {
                if !meta.is_dir() {
                    bail!(
                        "path `{}` exists but is not a directory",
                        LITE_LIBRARIES_DIR.display()
                    );
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(&*LITE_LIBRARIES_DIR)?;
            }
            Err(err) => return Err(err.into()),
        }

        task::block_in_place(|| Self::reload_libs(self.libs.clone()));

        let inotify = AsyncInotify::new(
            &*LITE_LIBRARIES_DIR,
            EventKindMask::CREATE
                | EventKindMask::MODIFY_NAME
                | EventKindMask::ACCESS_CLOSE
                | EventKindMask::REMOVE,
        )?;
        let libs = self.libs.clone();

        task::spawn(async move {
            if let Err(err) = Self::watch_loop(inotify, libs).await {
                error!("inotify watch loop exited with error: {err:?}")
            }
        });

        Ok(())
    }

    async fn check(&self, args: &ProcessInfo) -> PolicyDecision {
        let libs = self.libs.load();
        let inject_libs = args
            .package_info
            .as_deref()
            .and_then(|pkgs| pkgs.iter().find_map(|pkg| libs.get(&pkg.name)));

        if let Some(libs) = inject_libs {
            let actions: Vec<Action> = libs
                .iter()
                .filter_map(|entry| {
                    let name = entry
                        .path
                        .file_stem()
                        .and_then(|stem| stem.to_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let data = match entry.kind {
                        LibraryKind::Native => ActionData::LoadNative { name },
                        LibraryKind::Java => ActionData::LoadJava { name },
                    };

                    Action::new(Some(entry.fd.clone()), data)
                        .map_err(|error| warn!("failed to build library action: {error:#}"))
                        .ok()
                })
                .collect();

            return PolicyDecision::Allow(actions);
        }

        PolicyDecision::Deny
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android::packages::PackageInfo;
    use nix::unistd::{Gid, Uid};

    #[tokio::test]
    async fn check_owns_fd_across_snapshot_replacement() {
        let (fd, _write_fd) = nix::unistd::pipe().unwrap();
        let fd = Arc::new(fd);
        let weak_fd = Arc::downgrade(&fd);
        let libs = Libraries::from([(
            "com.example".into(),
            vec![CachedLibraryEntry {
                mtime: SystemTime::UNIX_EPOCH,
                path: "com.example@native.so".into(),
                fd,
                kind: LibraryKind::Native,
            }],
        )]);
        let provider = LiteLoaderPolicyProvider {
            libs: Arc::new(ArcSwap::from_pointee(libs)),
        };
        let process = ProcessInfo {
            uid: Uid::from_raw(10_123),
            gid: Gid::from_raw(10_123),
            is_system_server: false,
            is_child_zygote: false,
            package_info: Some(Arc::from([PackageInfo {
                name: "com.example".into(),
                app_id: 10_123,
                debuggable: false,
                data_dir: "/data/user/0/com.example".into(),
                seinfo: "default".into(),
                gids: Vec::new(),
            }])),
            nice_name: None,
            app_data_dir: None,
        };
        let snapshot = provider.libs.load_full();
        let PolicyDecision::Allow(actions) = provider.check(&process).await else {
            panic!("expected native library action");
        };

        provider.libs.store(Arc::new(Libraries::new()));

        assert!(matches!(
            provider.check(&process).await,
            PolicyDecision::Deny
        ));
        assert!(snapshot.contains_key("com.example"));
        drop(snapshot);
        assert!(weak_fd.upgrade().is_some());
        drop(actions);
        assert!(weak_fd.upgrade().is_none());
    }
}
