// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Authoritative guest-RAM dirty tracking and Save epoch coordination.

use guestmem::GuestMemoryDirtyTracker;
use guestmem::GuestMemoryWriteObserver;
use memory_range::MemoryRange;
use parking_lot::Mutex;
use std::sync::Arc;
use virt::PartitionDirtyMemory;

/// A frozen dirty set prepared for one Save attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RamDirtyEpoch {
    id: u64,
    ranges: Vec<MemoryRange>,
}

impl RamDirtyEpoch {
    /// Unique identifier within this tracker.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Coalesced logical guest-memory dirty ranges.
    pub fn ranges(&self) -> &[MemoryRange] {
        &self.ranges
    }
}

#[derive(Debug, Default)]
struct DirtyTrackerState {
    next_id: u64,
    active: Option<ActiveEpoch>,
}

#[derive(Clone, Copy, Debug)]
struct ActiveEpoch {
    id: u64,
    backend: usize,
}

/// Merges host-observed writes with hypervisor dirty-log collection.
#[derive(Debug)]
pub struct RamDirtyTracker {
    host: Arc<GuestMemoryDirtyTracker>,
    state: Mutex<DirtyTrackerState>,
}

/// Errors returned by dirty epoch preparation and completion.
#[derive(Debug, thiserror::Error)]
pub enum RamDirtyTrackingError {
    /// A different Save epoch is already active.
    #[error("a RAM dirty epoch is already active")]
    EpochActive,
    /// No epoch exists to complete.
    #[error("no RAM dirty epoch is active")]
    NoActiveEpoch,
    /// The completed epoch does not match the active epoch.
    #[error("RAM dirty epoch {actual} does not match active epoch {expected}")]
    EpochMismatch {
        /// Epoch supplied by the caller.
        actual: u64,
        /// Currently active epoch.
        expected: u64,
    },
    /// Completion used a different backend than preparation.
    #[error("RAM dirty epoch {0} is bound to a different hypervisor backend")]
    BackendMismatch(u64),
    /// The selected backend cannot report guest writes.
    #[error("the hypervisor backend does not support dirty-memory tracking")]
    HypervisorUnsupported,
    /// The backend failed while collecting its dirty set.
    #[error("failed to collect hypervisor dirty memory")]
    HypervisorCollection(#[source] anyhow::Error),
}

impl Default for RamDirtyTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl RamDirtyTracker {
    /// Creates an empty tracker.
    pub fn new() -> Self {
        Self {
            host: Arc::new(GuestMemoryDirtyTracker::default()),
            state: Mutex::new(DirtyTrackerState::default()),
        }
    }

    /// Returns the observer attached to the authoritative guest-memory mapper.
    pub(crate) fn observer(self: &Arc<Self>) -> Arc<dyn GuestMemoryWriteObserver> {
        self.clone()
    }

    /// Freezes one dirty epoch and merges host and backend ranges.
    pub fn prepare(
        &self,
        hypervisor: Option<&dyn PartitionDirtyMemory>,
    ) -> Result<RamDirtyEpoch, RamDirtyTrackingError> {
        let mut state = self.state.lock();
        if state.active.is_some() {
            return Err(RamDirtyTrackingError::EpochActive);
        }
        let hypervisor = hypervisor.ok_or(RamDirtyTrackingError::HypervisorUnsupported)?;
        let hypervisor_ranges = hypervisor
            .collect_dirty_ranges()
            .map_err(RamDirtyTrackingError::HypervisorCollection)?;
        let ranges = merge_ranges(
            self.host
                .dirty_ranges()
                .into_iter()
                .map(|range| MemoryRange::new(range))
                .chain(hypervisor_ranges),
        );
        state.next_id = state.next_id.wrapping_add(1);
        let id = state.next_id;
        state.active = Some(ActiveEpoch {
            id,
            backend: backend_identity(hypervisor),
        });
        Ok(RamDirtyEpoch { id, ranges })
    }

    /// Commits a prepared epoch after all Save artifacts are durable.
    pub fn commit(
        &self,
        epoch: &RamDirtyEpoch,
        hypervisor: Option<&dyn PartitionDirtyMemory>,
    ) -> Result<(), RamDirtyTrackingError> {
        let mut state = self.state.lock();
        let active = state.active.ok_or(RamDirtyTrackingError::NoActiveEpoch)?;
        if active.id != epoch.id {
            return Err(RamDirtyTrackingError::EpochMismatch {
                actual: epoch.id,
                expected: active.id,
            });
        }
        let hypervisor = hypervisor.ok_or(RamDirtyTrackingError::HypervisorUnsupported)?;
        if active.backend != backend_identity(hypervisor) {
            return Err(RamDirtyTrackingError::BackendMismatch(epoch.id));
        }
        hypervisor.commit_dirty_ranges();
        self.host.clear();
        state.active = None;
        Ok(())
    }

    /// Abandons a prepared epoch while retaining dirty ranges for retry.
    pub fn abort(
        &self,
        epoch: &RamDirtyEpoch,
        hypervisor: Option<&dyn PartitionDirtyMemory>,
    ) -> Result<(), RamDirtyTrackingError> {
        let mut state = self.state.lock();
        let active = state.active.ok_or(RamDirtyTrackingError::NoActiveEpoch)?;
        if active.id != epoch.id {
            return Err(RamDirtyTrackingError::EpochMismatch {
                actual: epoch.id,
                expected: active.id,
            });
        }
        let hypervisor = hypervisor.ok_or(RamDirtyTrackingError::HypervisorUnsupported)?;
        if active.backend != backend_identity(hypervisor) {
            return Err(RamDirtyTrackingError::BackendMismatch(epoch.id));
        }
        hypervisor.abort_dirty_ranges();
        state.active = None;
        Ok(())
    }
}

impl GuestMemoryWriteObserver for RamDirtyTracker {
    fn mark_dirty(&self, gpa: u64, len: u64) {
        self.host.mark_dirty(gpa, len);
    }
}

fn backend_identity(backend: &dyn PartitionDirtyMemory) -> usize {
    std::ptr::from_ref(backend).cast::<()>() as usize
}

fn merge_ranges(ranges: impl IntoIterator<Item = MemoryRange>) -> Vec<MemoryRange> {
    let mut ranges = ranges.into_iter().collect::<Vec<_>>();
    ranges.sort_unstable_by_key(|range| range.start());
    let mut merged: Vec<MemoryRange> = Vec::with_capacity(ranges.len());
    for range in ranges {
        if let Some(previous) = merged.last_mut()
            && previous.end() >= range.start()
        {
            *previous = MemoryRange::new(previous.start()..previous.end().max(range.end()));
        } else {
            merged.push(range);
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::Ordering;

    #[derive(Default)]
    struct Backend {
        ranges: Mutex<Vec<MemoryRange>>,
        committed: AtomicBool,
        aborted: AtomicBool,
    }

    impl PartitionDirtyMemory for Backend {
        fn collect_dirty_ranges(&self) -> anyhow::Result<Vec<MemoryRange>> {
            Ok(self.ranges.lock().clone())
        }

        fn commit_dirty_ranges(&self) {
            self.committed.store(true, Ordering::Relaxed);
            self.ranges.lock().clear();
        }

        fn abort_dirty_ranges(&self) {
            self.aborted.store(true, Ordering::Relaxed);
        }
    }

    #[test]
    fn prepare_merges_host_and_backend_ranges() {
        let tracker = RamDirtyTracker::new();
        tracker.mark_dirty(0x1001, 1);
        let backend = Backend::default();
        *backend.ranges.lock() = vec![
            MemoryRange::new(0x2000..0x3000),
            MemoryRange::new(0x0000..0x1000),
        ];

        let epoch = tracker.prepare(Some(&backend)).unwrap();
        assert_eq!(epoch.ranges(), [MemoryRange::new(0x0000..0x3000)]);
        tracker.commit(&epoch, Some(&backend)).unwrap();
        assert!(backend.committed.load(Ordering::Relaxed));
        assert!(backend.ranges.lock().is_empty());
        assert!(tracker.host.dirty_ranges().is_empty());
    }

    #[test]
    fn abort_retains_dirty_sources_for_retry() {
        let tracker = RamDirtyTracker::new();
        tracker.mark_dirty(0, 1);
        let backend = Backend::default();
        *backend.ranges.lock() = vec![MemoryRange::new(0x1000..0x2000)];

        let epoch = tracker.prepare(Some(&backend)).unwrap();
        tracker.abort(&epoch, Some(&backend)).unwrap();
        assert!(backend.aborted.load(Ordering::Relaxed));
        let retry = tracker.prepare(Some(&backend)).unwrap();
        assert_eq!(retry.ranges(), epoch.ranges());
    }

    #[test]
    fn rejects_overlapping_active_epochs() {
        let tracker = RamDirtyTracker::new();
        let backend = Backend::default();
        let epoch = tracker.prepare(Some(&backend)).unwrap();
        assert!(matches!(
            tracker.prepare(Some(&backend)),
            Err(RamDirtyTrackingError::EpochActive)
        ));
        tracker.abort(&epoch, Some(&backend)).unwrap();
    }
}
