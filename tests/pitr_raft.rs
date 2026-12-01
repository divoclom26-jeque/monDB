use std::sync::{Arc, Mutex};

use litecore::{
    restore_to_point_in_time, send_append_entries_tcp, send_request_vote_tcp,
    start_raft_peer_server, EngineConfig, InMemoryObjectStore, LocalObjectStore, PitrShipper,
    RaftNode, Role, SimulatedClock, SimulatedRaftCluster, SimulatedStorage, StorageEngine,
    WalEntry,
};

#[test]
fn pitr_streams_snapshot_and_wal_and_restores_exact_millisecond() {
    let sim_src = Arc::new(SimulatedStorage::new(10));
    let clock = Arc::new(SimulatedClock::new(1_000));
    let store = Arc::new(InMemoryObjectStore::new());
    let cfg = EngineConfig::default();

    let mut db = StorageEngine::open_with_clock(sim_src, clock.clone(), cfg).unwrap();
    let mut shipper = PitrShipper::new(store.clone()).unwrap();

    // t = 1_000: initial state + base snapshot upload
    db.put(b"acct:1", b"1000").unwrap();
    db.put(b"acct:2", b"2000").unwrap();
    shipper.upload_base_snapshot(&mut db).unwrap();
    let _ = shipper.ship_pending_wal(&mut db).unwrap();

    // t = 2_000: legitimate business update
    clock.set_ms(2_000);
    db.put(b"acct:1", b"1500").unwrap();
    db.put(b"acct:3", b"3000").unwrap();
    shipper.ship_pending_wal(&mut db).unwrap();

    // t = 5_000: accidental catastrophic delete!
    clock.set_ms(5_000);
    db.delete(b"acct:1").unwrap();
    db.delete(b"acct:2").unwrap();
    db.put(b"acct:3", b"CORRUPTED_BY_BAD_MIGRATION").unwrap();
    shipper.ship_pending_wal(&mut db).unwrap();

    // Restore to t = 3_000 (BEFORE the bad migration at t = 5_000!)
    let target_sim = Arc::new(SimulatedStorage::new(99));
    let mut restored = restore_to_point_in_time(
        store.as_ref(),
        3_000,
        target_sim,
        clock,
        cfg,
    )
    .unwrap();

    assert_eq!(restored.get(b"acct:1").unwrap(), Some(b"1500".to_vec()));
    assert_eq!(restored.get(b"acct:2").unwrap(), Some(b"2000".to_vec()));
    assert_eq!(restored.get(b"acct:3").unwrap(), Some(b"3000".to_vec()));
}

#[test]
fn local_object_store_pitr_persists_on_disk() {
    let dir = std::env::temp_dir().join(format!("litecore_pitr_obj_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let store = Arc::new(LocalObjectStore::open(&dir).unwrap());
    let sim = Arc::new(SimulatedStorage::new(22));
    let clock = Arc::new(SimulatedClock::new(10_000));
    let mut db = StorageEngine::open_with_clock(sim, clock.clone(), EngineConfig::default()).unwrap();
    let mut shipper = PitrShipper::new(store.clone()).unwrap();

    db.put(b"k1", b"v1").unwrap();
    shipper.upload_base_snapshot(&mut db).unwrap();
    clock.set_ms(12_000);
    db.put(b"k2", b"v2").unwrap();
    assert!(shipper.ship_pending_wal(&mut db).unwrap().is_some());

    let restored_sim = Arc::new(SimulatedStorage::new(23));
    let mut restored = restore_to_point_in_time(
        store.as_ref(),
        12_000,
        restored_sim,
        clock,
        EngineConfig::default(),
    )
    .unwrap();
    assert_eq!(restored.get(b"k1").unwrap(), Some(b"v1".to_vec()));
    assert_eq!(restored.get(b"k2").unwrap(), Some(b"v2".to_vec()));

    let _ = std::fs::remove_dir_all(&dir);
}

fn make_raft_node(id: u64, peers: Vec<u64>) -> RaftNode {
    let sim = Arc::new(SimulatedStorage::new(id * 100));
    let eng = StorageEngine::open(sim, EngineConfig::default()).unwrap();
    RaftNode::new(id, peers, eng)
}

#[test]
fn raft_3node_election_replication_failover_and_split_brain_prevention() {
    let mut cluster = SimulatedRaftCluster::new(vec![
        make_raft_node(1, vec![2, 3]),
        make_raft_node(2, vec![1, 3]),
        make_raft_node(3, vec![1, 2]),
    ]);

    // 1. Elect initial leader cleanly within 20 ticks.
    cluster.step_ticks(20).unwrap();
    let leaders = cluster.leader_ids();
    assert_eq!(leaders.len(), 1, "must elect exactly 1 leader");
    let first_leader = leaders[0];

    // 2. Propose writes and replicate across all 3 nodes.
    cluster
        .propose_to_leader(vec![WalEntry::put(b"cfg:env".to_vec(), b"prod".to_vec())], 4)
        .unwrap();

    for id in [1u64, 2, 3] {
        let got = cluster
            .nodes
            .get_mut(&id)
            .unwrap()
            .engine
            .get(b"cfg:env")
            .unwrap();
        assert_eq!(got, Some(b"prod".to_vec()), "node {id} missing entry");
    }

    // 3. Isolate old leader (minority partition of 1 vs majority of 2)!
    cluster.partition_node(first_leader);

    // Majority side must elect a NEW leader while old leader cannot commit minority writes.
    cluster.step_ticks(30).unwrap();
    let active_majority_leaders: Vec<u64> = cluster
        .nodes
        .values()
        .filter(|n| n.id != first_leader && n.role == Role::Leader)
        .map(|n| n.id)
        .collect();
    assert_eq!(active_majority_leaders.len(), 1);
    let new_leader = active_majority_leaders[0];
    assert_ne!(new_leader, first_leader);

    // Write committed on new majority leader!
    cluster
        .propose_to_leader(vec![WalEntry::put(b"cfg:ha".to_vec(), b"failover-ok".to_vec())], 4)
        .unwrap();

    // Verify isolated old leader does NOT have cfg:ha yet.
    assert_eq!(
        cluster
            .nodes
            .get_mut(&first_leader)
            .unwrap()
            .engine
            .get(b"cfg:ha")
            .unwrap(),
        None
    );

    // 4. Heal partition -> old leader steps down to Follower and catches up automatically!
    cluster.heal_partition(first_leader);
    cluster.step_ticks(10).unwrap();

    assert_eq!(cluster.leader_ids().len(), 1);
    assert_eq!(cluster.nodes[&first_leader].role, Role::Follower);
    assert_eq!(
        cluster
            .nodes
            .get_mut(&first_leader)
            .unwrap()
            .engine
            .get(b"cfg:ha")
            .unwrap(),
        Some(b"failover-ok".to_vec())
    );
}

#[test]
fn raft_tcp_peer_rpc_replicates_write_over_real_sockets() {
    let follower_node = Arc::new(Mutex::new(make_raft_node(2, vec![1, 3])));
    let srv = start_raft_peer_server("127.0.0.1:0", follower_node.clone()).unwrap();
    let peer_addr = srv.local_addr.to_string();

    let mut leader = make_raft_node(1, vec![2, 3]);
    let vote_req = litecore::raft::RequestVoteReq {
        term: 1,
        candidate_id: 1,
        last_log_index: 0,
        last_log_term: 0,
    };
    let vote_resp = send_request_vote_tcp(&peer_addr, &vote_req).unwrap();
    assert!(vote_resp.vote_granted);

    // Leader replicates an entry over TCP AppendEntries RPC.
    let append_req = litecore::raft::AppendEntriesReq {
        term: 1,
        leader_id: 1,
        prev_log_index: 0,
        prev_log_term: 0,
        entries: vec![litecore::raft::RaftLogEntry {
            index: 1,
            term: 1,
            entries: vec![WalEntry::put(b"tcp:raft".to_vec(), b"replicated".to_vec())],
        }],
        leader_commit: 1,
    };
    let append_resp = send_append_entries_tcp(&peer_addr, &append_req).unwrap();
    assert!(append_resp.success);
    assert_eq!(append_resp.match_index, 1);

    // Verify follower applied committed Raft entry directly into its StorageEngine!
    assert_eq!(
        follower_node.lock().unwrap().engine.get(b"tcp:raft").unwrap(),
        Some(b"replicated".to_vec())
    );
    leader.current_term = 1;
    srv.stop();
}
