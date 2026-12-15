// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Delta memory snapshot format and extent-index validation.

use anyhow::Context;
use mesh::payload::Protobuf;
use std::path::Path;

const MEMORY_DELTA_INDEX_VERSION: u32 = 1;
const MAX_DELTA_INDEX_BYTES: usize = 64 * 1024 * 1024;
const MAX_DELTA_EXTENTS: usize = 1_000_000;
const MAX_DELTA_DATA_BYTES: u64 = 64 * 1024 * 1024 * 1024 * 1024;

/// Describes where snapshot memory is stored.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub enum SnapshotMemoryDescriptor {
    /// A standalone full `memory.bin`.
    #[mesh(1)]
    Full,
    /// A delta whose base is identified by snapshot and memory generation.
    #[mesh(2)]
    Delta(SnapshotDeltaDescriptor),
}

/// Delta artifact identity and lineage.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct SnapshotDeltaDescriptor {
    /// Snapshot containing the base memory generation.
    #[mesh(1, encoding = "mesh::payload::encoding::ZeroCopyEncoding")]
    pub parent_snapshot_id: guid::Guid,
    /// Immutable parent memory generation within the lineage.
    #[mesh(2)]
    pub parent_memory_generation: u64,
    /// Name of the delta extent-index artifact.
    #[mesh(3)]
    pub index_file: String,
    /// Name of the packed delta-data artifact.
    #[mesh(4)]
    pub data_file: String,
}

/// One packed delta-data range copied into guest RAM.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct MemoryDeltaExtent {
    /// Logical guest-memory output offset.
    #[mesh(1)]
    pub memory_offset: u64,
    /// Offset in the packed delta-data file.
    #[mesh(2)]
    pub data_offset: u64,
    /// Number of bytes copied.
    #[mesh(3)]
    pub length: u64,
}

/// Bounded index describing a packed memory delta artifact.
#[derive(Clone, Debug, PartialEq, Eq, Protobuf)]
#[mesh(package = "openvmm.snapshot")]
pub struct MemoryDeltaIndex {
    /// Index format version.
    #[mesh(1)]
    pub version: u32,
    /// Exact packed delta-data length.
    #[mesh(2)]
    pub data_size_bytes: u64,
    /// Extents sorted by logical guest-memory offset.
    #[mesh(3)]
    pub extents: Vec<MemoryDeltaExtent>,
}

/// Validation error for a memory delta index.
#[derive(Debug, thiserror::Error)]
pub enum MemoryDeltaIndexError {
    /// Unsupported index wire format.
    #[error(
        "memory delta index version {0} is not supported (expected {MEMORY_DELTA_INDEX_VERSION})"
    )]
    UnsupportedVersion(u32),
    /// The encoded index is too large to load.
    #[error("memory delta index exceeds the {MAX_DELTA_INDEX_BYTES}-byte limit")]
    IndexTooLarge,
    /// Too many extents were supplied.
    #[error("memory delta index exceeds the {MAX_DELTA_EXTENTS}-extent limit")]
    TooManyExtents,
    /// The packed delta data is larger than the supported bound.
    #[error("memory delta data size {0:#x} exceeds the {MAX_DELTA_DATA_BYTES:#x}-byte limit")]
    DataTooLarge(u64),
    /// The zero-length data layout is inconsistent.
    #[error("empty memory delta must have exactly zero data bytes")]
    InvalidEmptyData,
    /// Arithmetic overflow while checking an extent.
    #[error("extent {index} range overflows")]
    RangeOverflow {
        /// Zero-based extent index.
        index: usize,
    },
    /// Extent is not aligned to the page size.
    #[error(
        "extent {index} is not aligned: memory offset {memory_offset:#x}, length {length:#x}, page size {page_size:#x}"
    )]
    Unaligned {
        /// Zero-based extent index.
        index: usize,
        /// Logical memory offset.
        memory_offset: u64,
        /// Extent length.
        length: u64,
        /// Required alignment.
        page_size: u64,
    },
    /// Extent has no bytes or aliases the previous data range.
    #[error("extent {index} has invalid length")]
    EmptyExtent {
        /// Zero-based extent index.
        index: usize,
    },
    /// Extents are not strictly ordered.
    #[error("extent {index} is not strictly after extent {}", index.saturating_sub(1))]
    UnsortedExtent {
        /// Zero-based extent index.
        index: usize,
    },
    /// A memory extent falls outside the logical guest RAM.
    #[error(
        "extent {index} memory range {start:#x}..{end:#x} exceeds guest RAM size {memory_size:#x}"
    )]
    MemoryOutOfBounds {
        /// Zero-based extent index.
        index: usize,
        /// Logical start offset.
        start: u64,
        /// Logical end offset.
        end: u64,
        /// Configured logical memory size.
        memory_size: u64,
    },
    /// A data extent falls outside the packed data artifact.
    #[error(
        "extent {index} data range {start:#x}..{end:#x} exceeds packed data size {data_size:#x}"
    )]
    DataOutOfBounds {
        /// Zero-based extent index.
        index: usize,
        /// Packed data start offset.
        start: u64,
        /// Packed data end offset.
        end: u64,
        /// Exact packed data size.
        data_size: u64,
    },
    /// Packed data offset overlaps another extent.
    #[error("extent {index} data range overlaps a previous extent")]
    OverlappingData {
        /// Zero-based extent index.
        index: usize,
    },
}

impl MemoryDeltaIndex {
    /// Create a version-one index.
    pub fn new(data_size_bytes: u64, extents: Vec<MemoryDeltaExtent>) -> Self {
        Self {
            version: MEMORY_DELTA_INDEX_VERSION,
            data_size_bytes,
            extents,
        }
    }

    /// Validate version, bounds, alignment, and ordering.
    pub fn validate(
        &self,
        memory_size_bytes: u64,
        page_size_bytes: u32,
    ) -> Result<(), MemoryDeltaIndexError> {
        if self.version != MEMORY_DELTA_INDEX_VERSION {
            return Err(MemoryDeltaIndexError::UnsupportedVersion(self.version));
        }
        if self.extents.len() > MAX_DELTA_EXTENTS {
            return Err(MemoryDeltaIndexError::TooManyExtents);
        }
        if self.data_size_bytes > MAX_DELTA_DATA_BYTES {
            return Err(MemoryDeltaIndexError::DataTooLarge(self.data_size_bytes));
        }
        if page_size_bytes == 0 {
            return Err(MemoryDeltaIndexError::Unaligned {
                index: 0,
                memory_offset: 0,
                length: 0,
                page_size: 0,
            });
        }
        if self.extents.is_empty() && self.data_size_bytes != 0 {
            return Err(MemoryDeltaIndexError::InvalidEmptyData);
        }

        let mut previous_memory_end = None;
        let mut previous_data_end = None;
        for (index, extent) in self.extents.iter().enumerate() {
            if extent.length == 0 {
                return Err(MemoryDeltaIndexError::EmptyExtent { index });
            }
            if extent.memory_offset % u64::from(page_size_bytes) != 0
                || extent.length % u64::from(page_size_bytes) != 0
                || extent.data_offset % u64::from(page_size_bytes) != 0
            {
                return Err(MemoryDeltaIndexError::Unaligned {
                    index,
                    memory_offset: extent.memory_offset,
                    length: extent.length,
                    page_size: u64::from(page_size_bytes),
                });
            }

            let memory_end = extent
                .memory_offset
                .checked_add(extent.length)
                .ok_or(MemoryDeltaIndexError::RangeOverflow { index })?;
            let data_end = extent
                .data_offset
                .checked_add(extent.length)
                .ok_or(MemoryDeltaIndexError::RangeOverflow { index })?;

            if previous_memory_end.is_some_and(|end| extent.memory_offset < end) {
                return Err(MemoryDeltaIndexError::UnsortedExtent { index });
            }
            if memory_end > memory_size_bytes {
                return Err(MemoryDeltaIndexError::MemoryOutOfBounds {
                    index,
                    start: extent.memory_offset,
                    end: memory_end,
                    memory_size: memory_size_bytes,
                });
            }
            if data_end > self.data_size_bytes {
                return Err(MemoryDeltaIndexError::DataOutOfBounds {
                    index,
                    start: extent.data_offset,
                    end: data_end,
                    data_size: self.data_size_bytes,
                });
            }
            if previous_data_end.is_some_and(|end| extent.data_offset < end) {
                return Err(MemoryDeltaIndexError::OverlappingData { index });
            }

            previous_memory_end = Some(memory_end);
            previous_data_end = Some(data_end);
        }
        Ok(())
    }

    /// Encode a validated index with an explicit encoded-size bound.
    pub fn encode(
        &self,
        memory_size_bytes: u64,
        page_size_bytes: u32,
    ) -> Result<Vec<u8>, MemoryDeltaIndexError> {
        self.validate(memory_size_bytes, page_size_bytes)?;
        let bytes = mesh::payload::encode(self.clone());
        if bytes.len() > MAX_DELTA_INDEX_BYTES {
            return Err(MemoryDeltaIndexError::IndexTooLarge);
        }
        Ok(bytes)
    }

    /// Decode an index, enforcing the encoded-size bound before allocation.
    pub fn decode(bytes: &[u8]) -> anyhow::Result<Self> {
        anyhow::ensure!(
            bytes.len() <= MAX_DELTA_INDEX_BYTES,
            "memory delta index exceeds the {MAX_DELTA_INDEX_BYTES}-byte limit"
        );
        Ok(mesh::payload::decode(bytes)?)
    }
}

impl SnapshotMemoryDescriptor {
    /// Validate descriptor semantics.
    pub fn validate(&self) -> anyhow::Result<()> {
        match self {
            Self::Full => Ok(()),
            Self::Delta(delta) => delta.validate(),
        }
    }
}

impl SnapshotDeltaDescriptor {
    /// Validate lineage identity and artifact names.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.parent_snapshot_id.is_zero(),
            "delta parent snapshot ID is zero"
        );
        anyhow::ensure!(
            self.parent_memory_generation != 0,
            "delta parent memory generation is zero"
        );
        anyhow::ensure!(
            self.index_file == "memory.delta.index",
            "delta index artifact must be named memory.delta.index"
        );
        anyhow::ensure!(
            self.data_file == "memory.delta",
            "delta data artifact must be named memory.delta"
        );
        Ok(())
    }

    /// Validate the descriptor and require both named artifacts to exist as files.
    pub fn validate_artifacts(&self, dir: &Path) -> anyhow::Result<()> {
        self.validate()?;
        for name in [&self.index_file, &self.data_file] {
            let metadata = fs_err::symlink_metadata(dir.join(name))
                .with_context(|| format!("missing delta artifact {name}"))?;
            anyhow::ensure!(
                metadata.file_type().is_file(),
                "delta artifact {name} is not a regular file"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: u64 = 4096;

    fn index() -> MemoryDeltaIndex {
        MemoryDeltaIndex::new(
            3 * PAGE,
            vec![
                MemoryDeltaExtent {
                    memory_offset: PAGE,
                    data_offset: 0,
                    length: PAGE,
                },
                MemoryDeltaExtent {
                    memory_offset: 4 * PAGE,
                    data_offset: 2 * PAGE,
                    length: PAGE,
                },
            ],
        )
    }

    #[test]
    fn round_trips_valid_index() {
        let index = index();
        let bytes = index.encode(8 * PAGE, PAGE as u32).unwrap();
        assert_eq!(MemoryDeltaIndex::decode(&bytes).unwrap(), index);
    }

    #[test]
    fn rejects_duplicate_and_overlapping_memory_ranges() {
        for memory_offset in [PAGE, 2 * PAGE - 1] {
            let mut index = index();
            index.extents[1].memory_offset = memory_offset;
            assert!(index.validate(8 * PAGE, PAGE as u32).is_err());
        }
    }

    #[test]
    fn rejects_unaligned_or_empty_extents() {
        let mut unaligned = index();
        unaligned.extents[0].memory_offset += 1;
        assert!(matches!(
            unaligned.validate(8 * PAGE, PAGE as u32),
            Err(MemoryDeltaIndexError::Unaligned { .. })
        ));

        let mut empty = index();
        empty.extents[0].length = 0;
        assert!(matches!(
            empty.validate(8 * PAGE, PAGE as u32),
            Err(MemoryDeltaIndexError::EmptyExtent { .. })
        ));
    }

    #[test]
    fn rejects_overflow_and_artifact_bounds() {
        let mut overflow = index();
        overflow.extents[0].memory_offset = u64::MAX - PAGE + 1;
        assert!(matches!(
            overflow.validate(u64::MAX, PAGE as u32),
            Err(MemoryDeltaIndexError::RangeOverflow { .. })
        ));

        let mut out_of_bounds = index();
        out_of_bounds.extents[0].data_offset = 3 * PAGE;
        assert!(matches!(
            out_of_bounds.validate(8 * PAGE, PAGE as u32),
            Err(MemoryDeltaIndexError::DataOutOfBounds { .. })
        ));

        let mut overlapping_data = index();
        overlapping_data.extents[1].data_offset = 0;
        assert!(matches!(
            overlapping_data.validate(8 * PAGE, PAGE as u32),
            Err(MemoryDeltaIndexError::OverlappingData { .. })
        ));
    }

    #[test]
    fn rejects_unknown_version_and_truncated_index() {
        let mut unknown = index();
        unknown.version += 1;
        assert!(matches!(
            unknown.validate(8 * PAGE, PAGE as u32),
            Err(MemoryDeltaIndexError::UnsupportedVersion(_))
        ));

        let bytes = index().encode(8 * PAGE, PAGE as u32).unwrap();
        assert!(MemoryDeltaIndex::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn validates_delta_descriptor() {
        let descriptor = SnapshotDeltaDescriptor {
            parent_snapshot_id: guid::guid!("3099921d-f0e6-48aa-9d58-8fd4811ce4d2"),
            parent_memory_generation: 3,
            index_file: "memory.delta.index".into(),
            data_file: "memory.delta".into(),
        };
        descriptor.validate().unwrap();

        let mut invalid = descriptor.clone();
        invalid.data_file = "elsewhere.bin".into();
        assert!(invalid.validate().is_err());

        let dir = tempfile::tempdir().unwrap();
        assert!(descriptor.validate_artifacts(dir.path()).is_err());
        std::fs::write(dir.path().join(&descriptor.index_file), b"index").unwrap();
        assert!(descriptor.validate_artifacts(dir.path()).is_err());
        std::fs::write(dir.path().join(&descriptor.data_file), b"data").unwrap();
        descriptor.validate_artifacts(dir.path()).unwrap();
    }
}
