//! Low-frequency cached view of the numeric patch levels used by attestation.
//!
//! Attestation is a hot path, so it reads only this in-memory snapshot instead
//! of touching `patch.state` or properties on every request. The daemon writes
//! the authoritative string values to `patch.state`; this module caches their
//! numeric wire form and applies the same values to live KeyMint TA instances.

use std::sync::{Mutex, Once, RwLock};
use std::time::Duration;

use anyhow::{Context, Result};

const REFRESH_INTERVAL: Duration = Duration::from_secs(10);

/// Effective numeric patch levels used by local and remote attestation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PatchLevels {
    pub os: Option<u32>,
    pub vendor: Option<u32>,
    pub boot: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PatchSnapshot {
    pub patch_levels: PatchLevels,
    /// Config generation this snapshot was built from. A refresh that read an
    /// older config must not roll a newer snapshot back.
    pub generation: u64,
}

static SNAPSHOT: RwLock<PatchSnapshot> = RwLock::new(PatchSnapshot {
    patch_levels: PatchLevels {
        os: None,
        vendor: None,
        boot: None,
    },
    generation: 0,
});
static REFRESH_LOCK: Mutex<()> = Mutex::new(());
static STARTED: Once = Once::new();

/// Current snapshot. Cheap in-memory read; safe on the attestation path.
pub fn snapshot() -> PatchSnapshot {
    match SNAPSHOT.read() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

/// Load the cache once and keep it fresh off the attestation path.
pub fn start() {
    STARTED.call_once(|| {
        if let Err(error) = refresh_and_apply() {
            log::warn!("initial patch state load failed: {error:#}");
        }
        match kmr_common::runtime::file_watch::spawn_path_watcher_including_removal(
            "patch-state-watch",
            std::path::PathBuf::from(crate::patch_policy::STATE_PATH),
            |_trigger| {
                if let Err(error) = refresh_and_apply() {
                    log::warn!("patch state refresh after file change failed: {error:#}");
                }
            },
        ) {
            Ok(()) => {}
            Err(error) => log::debug!("patch state watcher not installed: {error:#}"),
        }
        if let Err(error) = std::thread::Builder::new()
            .name("patch-state-cache".to_string())
            .spawn(|| loop {
                std::thread::sleep(REFRESH_INTERVAL);
                if let Err(error) = refresh_and_apply() {
                    log::warn!("periodic patch state refresh failed: {error:#}");
                }
            })
        {
            log::warn!("failed to start patch state refresher: {error:#}");
        }
    });
}

/// Re-read the effective patch levels and update the live TA instances.
///
/// Serialized so the watcher, periodic timer, and config reload cannot race.
pub fn refresh_and_apply() -> Result<()> {
    let _guard = match REFRESH_LOCK.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let next = {
        let guard = match crate::config::config().read() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let generation = crate::config::generation();
        snapshot_for_config(&guard, generation)
    };
    install(next);

    let wire = crate::patch_policy::read_state()
        .and_then(|levels| crate::patch_policy::wire_levels(&levels));
    {
        static LAST: Mutex<Option<Option<(u32, u32, u32)>>> = Mutex::new(None);
        let mut guard = match LAST.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if *guard == Some(wire) {
            return Ok(());
        }
        *guard = Some(wire);
    }
    crate::keymaster::keymint_device::apply_attestation_patch_levels(wire)
        .context("apply attestation patch levels")?;
    Ok(())
}

/// Build the snapshot belonging to `cfg` at `generation`.
pub(crate) fn snapshot_for_config(cfg: &crate::config::Config, generation: u64) -> PatchSnapshot {
    let (os, vendor, boot) = crate::remote::current_patch_levels_for_config(cfg);
    PatchSnapshot {
        patch_levels: PatchLevels { os, vendor, boot },
        generation,
    }
}

/// Install `next` unless a newer generation is already cached.
pub(crate) fn install(next: PatchSnapshot) -> bool {
    let mut current = match SNAPSHOT.write() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if current.generation > next.generation || *current == next {
        return false;
    }
    log::info!(
        "patch state changed: os={:?} vendor={:?} boot={:?}",
        next.patch_levels.os,
        next.patch_levels.vendor,
        next.patch_levels.boot
    );
    *current = next;
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_is_cheap_clone_and_empty_when_unset() {
        let snapshot = snapshot();
        assert_eq!(snapshot.patch_levels, PatchLevels::default());
    }
}
