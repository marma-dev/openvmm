// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Capture dirty guest RAM into a packed delta file.

use super::LoadedVm;
use anyhow::Context;
use guestmem::GuestMemory;
use memory_range::MemoryRange;
use openvmm_defs::rpc::PreparedGuestMemorySave;
use openvmm_helpers::snapshot::MemoryDeltaExtent;
use openvmm_helpers::snapshot::MemoryDeltaIndex;
use std::fs::File;
use std::io::BufWriter;
use std::io::Seek;
use std::io::Write;

const COPY_CHUNK_SIZE: u64 = 1024 * 1024;

impl LoadedVm {
    pub(super) fn prepare_guest_memory_save(
        &mut self,
        file: File,
    ) -> anyhow::Result<PreparedGuestMemorySave> {
        anyhow::ensure!(
            !self.running,
            "VM must be paused to prepare guest memory delta"
        );
        anyhow::ensure!(
            self.pending_memory_save.is_none(),
            "a guest memory delta is already prepared"
        );

        let tracker = self
            .inner
            .memory_manager
            .dirty_tracker()
            .cloned()
            .context("guest memory dirty tracking is not enabled")?;
        let dirty_backend = self.inner.partition.dirty_memory();
        let epoch = tracker.prepare(dirty_backend)?;
        let capture = capture_delta_memory(
            &self.inner.gm,
            self.inner.mem_layout.ram().iter().map(|range| range.range),
            epoch.ranges(),
            file,
        );
        let (index_bytes, data_size_bytes) = match capture {
            Ok(result) => result,
            Err(error) => {
                if let Err(abort_error) = tracker.abort(&epoch, dirty_backend) {
                    anyhow::bail!(
                        "failed to abort guest memory delta after capture error: {abort_error:#}; capture error: {error:#}"
                    );
                }
                return Err(error);
            }
        };
        let result = PreparedGuestMemorySave {
            epoch_id: epoch.id(),
            index_bytes,
            data_size_bytes,
        };
        self.pending_memory_save = Some(epoch);
        Ok(result)
    }

    pub(super) fn commit_guest_memory_save(&mut self, epoch_id: u64) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.running,
            "VM must remain paused while committing guest memory delta"
        );
        let epoch = self
            .pending_memory_save
            .as_ref()
            .context("no guest memory delta is prepared")?;
        anyhow::ensure!(
            epoch.id() == epoch_id,
            "guest memory delta epoch {epoch_id} does not match prepared epoch {}",
            epoch.id()
        );
        self.inner
            .memory_manager
            .dirty_tracker()
            .context("guest memory dirty tracking is not enabled")?
            .commit(epoch, self.inner.partition.dirty_memory())?;
        self.pending_memory_save = None;
        Ok(())
    }

    pub(super) fn abort_guest_memory_save(&mut self, epoch_id: u64) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.running,
            "VM must remain paused while aborting guest memory delta"
        );
        let epoch = self
            .pending_memory_save
            .as_ref()
            .context("no guest memory delta is prepared")?;
        anyhow::ensure!(
            epoch.id() == epoch_id,
            "guest memory delta epoch {epoch_id} does not match prepared epoch {}",
            epoch.id()
        );
        self.inner
            .memory_manager
            .dirty_tracker()
            .context("guest memory dirty tracking is not enabled")?
            .abort(epoch, self.inner.partition.dirty_memory())?;
        self.pending_memory_save = None;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct DeltaSource {
    gpa: u64,
    memory_offset: u64,
    length: u64,
}

fn delta_sources(
    ram_ranges: impl IntoIterator<Item = MemoryRange>,
    dirty_ranges: &[MemoryRange],
) -> anyhow::Result<(Vec<DeltaSource>, u64)> {
    let mut memory_offset = 0u64;
    let mut sources = Vec::new();
    for ram in ram_ranges {
        for dirty in dirty_ranges {
            let intersection = ram.intersection(dirty);
            if intersection.is_empty() {
                continue;
            }
            sources.push(DeltaSource {
                gpa: intersection.start(),
                memory_offset: memory_offset
                    .checked_add(intersection.start() - ram.start())
                    .context("guest memory packed offset overflow")?,
                length: intersection.len(),
            });
        }
        memory_offset = memory_offset
            .checked_add(ram.len())
            .context("guest memory packed size overflow")?;
    }
    sources.sort_unstable_by_key(|source| source.memory_offset);
    Ok((sources, memory_offset))
}

fn capture_delta_memory(
    memory: &GuestMemory,
    ram_ranges: impl IntoIterator<Item = MemoryRange>,
    dirty_ranges: &[MemoryRange],
    mut file: File,
) -> anyhow::Result<(Vec<u8>, u64)> {
    let (sources, memory_size_bytes) = delta_sources(ram_ranges, dirty_ranges)?;
    file.set_len(0)
        .context("failed to truncate guest memory delta file")?;
    file.rewind()
        .context("failed to rewind guest memory delta file")?;
    let mut writer = BufWriter::with_capacity(256 * 1024, file);
    let mut buffer = vec![0; COPY_CHUNK_SIZE as usize];
    let mut extents = Vec::with_capacity(sources.len());
    let mut data_offset = 0u64;

    for source in sources {
        extents.push(MemoryDeltaExtent {
            memory_offset: source.memory_offset,
            data_offset,
            length: source.length,
        });
        let mut copied = 0;
        while copied < source.length {
            let len = (source.length - copied).min(COPY_CHUNK_SIZE);
            let dest = &mut buffer[..len as usize];
            let gpa = source
                .gpa
                .checked_add(copied)
                .context("guest memory delta source overflow")?;
            memory
                .read_at(gpa, dest)
                .with_context(|| format!("failed to read dirty guest RAM at {gpa:#x}"))?;
            writer.write_all(dest).with_context(|| {
                format!("failed to write guest memory delta at {data_offset:#x}")
            })?;
            copied += len;
            data_offset = data_offset
                .checked_add(len)
                .context("guest memory delta data size overflow")?;
        }
    }
    writer
        .flush()
        .context("failed to flush guest memory delta")?;
    writer
        .get_ref()
        .sync_all()
        .context("failed to persist guest memory delta")?;

    let index = MemoryDeltaIndex::new(data_offset, extents);
    let index_bytes = index.encode(memory_size_bytes, guestmem::PAGE_SIZE as u32)?;
    Ok((index_bytes, data_offset))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn maps_dirty_gpas_to_packed_memory_offsets() {
        let (sources, size) = delta_sources(
            [
                MemoryRange::new(0x0000..0x4000),
                MemoryRange::new(0x1_0000..0x1_4000),
            ],
            &[
                MemoryRange::new(0x1000..0x2000),
                MemoryRange::new(0x1_2000..0x1_4000),
            ],
        )
        .unwrap();
        assert_eq!(size, 0x8000);
        assert_eq!(
            sources
                .iter()
                .map(|source| (source.gpa, source.memory_offset, source.length))
                .collect::<Vec<_>>(),
            [(0x1000, 0x1000, 0x1000), (0x1_2000, 0x6000, 0x2000)]
        );
    }

    #[test]
    fn captures_packed_delta_and_index() {
        let memory = GuestMemory::allocate(0x8000);
        memory.fill_at(0x1000, 0x5a, 0x1000).unwrap();
        memory.fill_at(0x5000, 0xa5, 0x2000).unwrap();
        let ram = [MemoryRange::new(0..0x8000)];
        let dirty = [
            MemoryRange::new(0x1000..0x2000),
            MemoryRange::new(0x5000..0x7000),
        ];
        let file = tempfile::tempfile().unwrap();
        let mut data_file = file.try_clone().unwrap();

        let (index_bytes, data_size) = capture_delta_memory(&memory, ram, &dirty, file).unwrap();
        assert_eq!(data_size, 0x3000);
        let index = MemoryDeltaIndex::decode(&index_bytes).unwrap();
        index.validate(0x8000, guestmem::PAGE_SIZE as u32).unwrap();
        assert_eq!(
            index.extents,
            [
                MemoryDeltaExtent {
                    memory_offset: 0x1000,
                    data_offset: 0,
                    length: 0x1000,
                },
                MemoryDeltaExtent {
                    memory_offset: 0x5000,
                    data_offset: 0x1000,
                    length: 0x2000,
                },
            ]
        );

        data_file.rewind().unwrap();
        let mut data = Vec::new();
        data_file.read_to_end(&mut data).unwrap();
        assert_eq!(data.len(), 0x3000);
        assert!(data[..0x1000].iter().all(|byte| *byte == 0x5a));
        assert!(data[0x1000..].iter().all(|byte| *byte == 0xa5));
    }
}
