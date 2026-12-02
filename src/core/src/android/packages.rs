use crate::android::PER_USER_RANGE;
use crate::android::inotify::AsyncInotify;
use anyhow::Result;
use arc_swap::ArcSwap;
use log::{debug, error, info, warn};
use nix::unistd::{Gid, Uid};
use notify::event::{ModifyKind, RenameMode};
use notify::{EventKind, EventKindMask};
use once_cell::sync::Lazy;
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::task;
use tokio::task::JoinHandle;

static PACKAGE_LIST_FILE: Lazy<PathBuf> = Lazy::new(|| "/data/system/packages.list".into());

#[derive(Clone, Debug)]
pub struct PackageInfo {
    pub name: String,
    pub app_id: u32,
    pub debuggable: bool,
    pub data_dir: String,
    pub seinfo: String,
    pub gids: Vec<Gid>,
}

fn parse_gids(gids_str: &str) -> Option<Vec<Gid>> {
    if gids_str.is_empty() || gids_str == "none" {
        return Some(Vec::new());
    }

    gids_str
        .split(",")
        .map(|s| s.parse().ok().map(Gid::from_raw))
        .collect()
}

fn parse_line(line: &str) -> Option<PackageInfo> {
    let fields: Vec<&str> = line.split_ascii_whitespace().collect();

    if fields.len() < 6 {
        return None;
    }

    let name = fields[0].into();
    let app_id = fields[1].parse().ok()?;
    let debuggable = fields[2] != "0";
    let data_dir = fields[3].into();
    let seinfo = fields[4].into();
    let gids = parse_gids(fields[5])?;

    Some(PackageInfo {
        name,
        app_id,
        debuggable,
        data_dir,
        seinfo,
        gids,
    })
}

pub fn parse_package_list() -> Result<Vec<PackageInfo>> {
    let file = File::open(&*PACKAGE_LIST_FILE)?;
    let reader = BufReader::new(file);

    let packages: Vec<PackageInfo> = reader
        .lines()
        .map_while(Result::ok)
        .filter(|line| !line.is_empty())
        .filter_map(|line| parse_line(&line))
        .collect();

    Ok(packages)
}

pub struct PackageInfoService {
    data: Arc<ArcSwap<HashMap<u32, Arc<[PackageInfo]>>>>,
    _watch_task: JoinHandle<()>,
}

impl PackageInfoService {
    pub fn new() -> Result<Self> {
        let packages = task::block_in_place(parse_package_list)?;
        let map = Self::build_map(packages);

        info!(
            "parsed {} packages from packages.list",
            map.values().map(|v| v.len()).sum::<usize>()
        );

        let inotify = AsyncInotify::new(
            "/data/system",
            EventKindMask::CREATE | EventKindMask::MODIFY_NAME,
        )?;
        let data = Arc::new(ArcSwap::from_pointee(map));
        let data_clone = data.clone();

        let watch_task = task::spawn(async move {
            if let Err(err) = Self::watch_loop(inotify, data_clone).await {
                error!("inotify watch loop exited with error: {err:?}");
            }
        });

        Ok(Self {
            data,
            _watch_task: watch_task,
        })
    }

    pub fn query(&self, uid: Uid) -> Option<Arc<[PackageInfo]>> {
        let app_id = uid.as_raw() % PER_USER_RANGE;
        self.data.load().get(&app_id).cloned()
    }

    fn build_map(packages: Vec<PackageInfo>) -> HashMap<u32, Arc<[PackageInfo]>> {
        let mut map: HashMap<u32, Vec<PackageInfo>> = HashMap::new();

        for info in packages {
            map.entry(info.app_id).or_default().push(info);
        }

        map.into_iter()
            .map(|(uid, packages)| (uid, packages.into()))
            .collect()
    }

    async fn watch_loop(
        mut inotify: AsyncInotify,
        data: Arc<ArcSwap<HashMap<u32, Arc<[PackageInfo]>>>>,
    ) -> Result<()> {
        loop {
            let event = inotify.wait().await?;

            if event.kind == EventKind::Modify(ModifyKind::Name(RenameMode::To))
                && event.paths.contains(&PACKAGE_LIST_FILE)
            {
                debug!("detected packages.list update, reloading...");
                task::block_in_place(|| Self::reload_packages(&data));
            }
        }
    }

    fn reload_packages(data: &ArcSwap<HashMap<u32, Arc<[PackageInfo]>>>) {
        match parse_package_list() {
            Ok(packages) => {
                let new_map = Self::build_map(packages);
                let count: usize = new_map.values().map(|v| v.len()).sum();

                data.store(Arc::new(new_map));

                info!("reloaded {count} packages from packages.list");
            }
            Err(err) => {
                warn!("failed to reload packages.list: {err:?}, keeping old data");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn query_uses_app_id_and_owns_snapshot() {
        let app_id = 10_123;
        let data = Arc::new(ArcSwap::from_pointee(PackageInfoService::build_map(vec![
            PackageInfo {
                name: "com.example".into(),
                app_id,
                debuggable: false,
                data_dir: "/data/user/0/com.example".into(),
                seinfo: "default".into(),
                gids: Vec::new(),
            },
        ])));
        let service = PackageInfoService {
            data,
            _watch_task: tokio::spawn(std::future::pending()),
        };

        let snapshot = service.query(Uid::from_raw(1_010_123)).unwrap();
        service.data.store(Arc::new(HashMap::new()));

        assert!(service.query(Uid::from_raw(1_010_123)).is_none());
        assert_eq!(snapshot[0].name, "com.example");
    }
}
