// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::super::read_snapshot;
use super::super::tests::test_manifest;
use super::*;
use test_with_tracing::test;

#[test]
fn save_checks_the_encoded_state_size() {
    let manifest = test_manifest();
    let max_state = 256 * 1024 * 1024;
    prepare_manifest(&manifest, max_state).unwrap();
    let err = prepare_manifest(&manifest, max_state + 1).unwrap_err();
    assert!(err.to_string().contains("state.bin"), "{err:#}");
}

#[test]
fn encoded_manifest_limit_is_inclusive_and_checked_before_creating_directories() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("parent");
    let ram = dir.path().join("ram");
    std::fs::write(&ram, b"mem").unwrap();

    let mut manifest = test_manifest();
    let max_len = 1024 * 1024;
    manifest.openvmm_version = "x".repeat(max_len);
    let overhead = mesh::payload::encode(manifest.clone()).len() - max_len;
    manifest.openvmm_version.truncate(max_len - overhead);
    let snap = dir.path().join("snap");
    write_snapshot(&snap, &manifest, b"", &ram).unwrap();
    assert_eq!(
        std::fs::metadata(snap.join("manifest.bin")).unwrap().len(),
        max_len as u64
    );
    let (restored, _) = read_snapshot(&snap).unwrap();
    assert!(restored.openvmm_version == manifest.openvmm_version);

    manifest.openvmm_version.push('x');
    let err = write_snapshot(&parent.join("snap"), &manifest, b"", &ram).unwrap_err();
    assert!(err.to_string().contains("manifest.bin"), "{err:#}");
    assert!(!parent.exists());
}

#[test]
fn materialized_snapshot_requires_complete_memory() {
    let dir = tempfile::tempdir().unwrap();
    let ram = dir.path().join("ram");
    std::fs::write(&ram, [0; 16]).unwrap();
    let mut manifest = test_manifest();
    manifest.memory_size_bytes = 16;

    let snap = dir.path().join("snap");
    write_materialized_snapshot(&snap, &manifest, b"state", &ram).unwrap();
    assert_eq!(std::fs::read(snap.join("memory.bin")).unwrap().len(), 16);

    manifest.memory_size_bytes = 17;
    let err = write_materialized_snapshot(&dir.path().join("snap2"), &manifest, b"state", &ram)
        .unwrap_err();
    assert!(err.to_string().contains("does not match manifest length"));
    assert!(!dir.path().join("snap2").exists());
}

#[test]
fn delta_snapshot_is_atomically_published() {
    use super::super::MemoryDeltaExtent;
    use super::super::MemoryDeltaIndex;
    use super::super::SnapshotDeltaDescriptor;
    use super::super::SnapshotMemoryDescriptor;

    let dir = tempfile::tempdir().unwrap();
    let data_path = dir.path().join("prepared.delta");
    std::fs::write(&data_path, vec![0xa5; 0x1000]).unwrap();
    let mut manifest = test_manifest();
    manifest.memory_size_bytes = 0x2000;
    manifest.memory_descriptor = Some(SnapshotMemoryDescriptor::Delta(SnapshotDeltaDescriptor {
        parent_snapshot_id: guid::guid!("7b2a8c1e-5f4d-4e3a-9b6c-0d1e2f3a4b5c"),
        parent_memory_generation: 3,
        index_file: "memory.delta.index".into(),
        data_file: "memory.delta".into(),
    }));
    manifest.memory_is_independent = true;
    let index = MemoryDeltaIndex::new(
        0x1000,
        vec![MemoryDeltaExtent {
            memory_offset: 0x1000,
            data_offset: 0,
            length: 0x1000,
        }],
    );
    let index_bytes = index
        .encode(manifest.memory_size_bytes, manifest.page_size)
        .unwrap();
    let snapshot = dir.path().join("snapshot");

    write_delta_snapshot(&snapshot, &manifest, b"state", &data_path, &index_bytes).unwrap();

    assert!(snapshot.join("memory.delta").exists());
    assert!(snapshot.join("memory.delta.index").exists());
    assert!(snapshot.join("state.bin").exists());
    assert!(snapshot.join("manifest.bin").exists());
    assert!(!snapshot.join("memory.bin").exists());
    assert_eq!(
        std::fs::read(snapshot.join("memory.delta")).unwrap().len(),
        0x1000
    );
    assert_eq!(
        std::fs::read(snapshot.join("memory.delta.index")).unwrap(),
        index_bytes
    );
    let published_manifest: SnapshotManifest =
        mesh::payload::decode(&std::fs::read(snapshot.join("manifest.bin")).unwrap()).unwrap();
    assert_eq!(
        published_manifest.memory_descriptor,
        manifest.memory_descriptor
    );
    assert!(std::fs::read_dir(dir.path()).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".tmp-")
    }));
}

#[test]
fn delta_snapshot_rejects_data_index_mismatch_without_publishing() {
    use super::super::MemoryDeltaExtent;
    use super::super::MemoryDeltaIndex;
    use super::super::SnapshotDeltaDescriptor;
    use super::super::SnapshotMemoryDescriptor;

    let dir = tempfile::tempdir().unwrap();
    let data_path = dir.path().join("prepared.delta");
    std::fs::write(&data_path, [0; 0x1000]).unwrap();
    let mut manifest = test_manifest();
    manifest.memory_size_bytes = 0x2000;
    manifest.memory_descriptor = Some(SnapshotMemoryDescriptor::Delta(SnapshotDeltaDescriptor {
        parent_snapshot_id: guid::guid!("7b2a8c1e-5f4d-4e3a-9b6c-0d1e2f3a4b5c"),
        parent_memory_generation: 1,
        index_file: "memory.delta.index".into(),
        data_file: "memory.delta".into(),
    }));
    manifest.memory_is_independent = true;
    let index = MemoryDeltaIndex::new(
        0x2000,
        vec![MemoryDeltaExtent {
            memory_offset: 0,
            data_offset: 0,
            length: 0x1000,
        }],
    );
    let err = write_delta_snapshot(
        &dir.path().join("snapshot"),
        &manifest,
        b"state",
        &data_path,
        &index
            .encode(manifest.memory_size_bytes, manifest.page_size)
            .unwrap(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("does not match index length"));
    assert!(!dir.path().join("snapshot").exists());
}
