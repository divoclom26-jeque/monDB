//! Embedded Multi-Node Raft Consensus State Machine & TCP Peer Transport.
//!
//! Eliminates external HA orchestrators (`etcd`, `ZooKeeper`, `Patroni`):
//! - Leader election with log-completeness check (§5.4.1)
//! - Majority quorum `(N / 2) + 1` preventing split-brain during partitions
//! - Commit rule (§5.4.2) + deterministic state-machine apply into `StorageEngine`
//! - Both real TCP RPC transport and `SimulatedRaftCluster` for fault-injection testing

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::engine::StorageEngine;
use crate::error::{DbError, Result};
use crate::server::ServerHandle;
use crate::wal::{WalEntry, WalOp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Follower,
    Candidate,
    Leader,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftLogEntry {
    pub index: u64,
    pub term: u64,
    pub entries: Vec<WalEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestVoteReq {
    pub term: u64,
    pub candidate_id: u64,
    pub last_log_index: u64,
    pub last_log_term: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestVoteResp {
    pub term: u64,
    pub vote_granted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppendEntriesReq {
    pub term: u64,
    pub leader_id: u64,
    pub prev_log_index: u64,
    pub prev_log_term: u64,
    pub entries: Vec<RaftLogEntry>,
    pub leader_commit: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendEntriesResp {
    pub term: u64,
    pub success: bool,
    pub match_index: u64,
}

#[derive(Debug, Clone)]
pub enum OutgoingRpc {
    RequestVote { to: u64, req: RequestVoteReq },
    AppendEntries { to: u64, req: AppendEntriesReq },
}

/// Core single-node Raft state machine paired with a local `StorageEngine`.
pub struct RaftNode {
    pub id: u64,
    pub peers: Vec<u64>, // other node IDs in the cluster
    pub role: Role,
    pub current_term: u64,
    pub voted_for: Option<u64>,
    pub log: Vec<RaftLogEntry>, // log[0] is dummy sentinel at index 0, term 0
    pub commit_index: u64,
    pub last_applied: u64,

    votes_received: BTreeSet<u64>,
    next_index: BTreeMap<u64, u64>,
    match_index: BTreeMap<u64, u64>,

    ticks_since_heartbeat: u64,
    election_timeout_ticks: u64,
    heartbeat_interval_ticks: u64,

    pub engine: StorageEngine,
}

impl RaftNode {
    pub fn new(id: u64, peers: Vec<u64>, engine: StorageEngine) -> Self {
        Self {
            id,
            peers,
            role: Role::Follower,
            current_term: 0,
            voted_for: None,
            log: vec![RaftLogEntry {
                index: 0,
                term: 0,
                entries: Vec::new(),
            }],
            commit_index: 0,
            last_applied: 0,
            votes_received: BTreeSet::new(),
            next_index: BTreeMap::new(),
            match_index: BTreeMap::new(),
            ticks_since_heartbeat: 0,
            // Deterministic staggered timeout per node ID avoids split-vote livelocks.
            election_timeout_ticks: 6 + (id * 4),
            heartbeat_interval_ticks: 2,
            engine,
        }
    }

    pub fn cluster_size(&self) -> usize {
        self.peers.len() + 1
    }

    pub fn quorum(&self) -> usize {
        (self.cluster_size() / 2) + 1
    }

    pub fn last_log_index(&self) -> u64 {
        self.log.last().map_or(0, |e| e.index)
    }

    pub fn last_log_term(&self) -> u64 {
        self.log.last().map_or(0, |e| e.term)
    }

    fn log_term_at(&self, index: u64) -> Option<u64> {
        self.log.get(index as usize).map(|e| e.term)
    }

    /// Advances the node by 1 logical tick, returning any outbound RPCs to send.
    pub fn tick(&mut self) -> Result<Vec<OutgoingRpc>> {
        self.ticks_since_heartbeat += 1;
        let mut rpcs = Vec::new();

        match self.role {
            Role::Leader => {
                if self.ticks_since_heartbeat >= self.heartbeat_interval_ticks {
                    self.ticks_since_heartbeat = 0;
                    rpcs.extend(self.build_append_entries_for_all());
                }
            }
            Role::Follower | Role::Candidate => {
                if self.ticks_since_heartbeat >= self.election_timeout_ticks {
                    rpcs.extend(self.start_election());
                }
            }
        }

        self.apply_committed()?;
        Ok(rpcs)
    }

    fn start_election(&mut self) -> Vec<OutgoingRpc> {
        self.role = Role::Candidate;
        self.current_term += 1;
        self.voted_for = Some(self.id);
        self.votes_received.clear();
        self.votes_received.insert(self.id);
        self.ticks_since_heartbeat = 0;

        // Single-node cluster immediately becomes leader.
        if self.votes_received.len() >= self.quorum() {
            self.become_leader();
            return self.build_append_entries_for_all();
        }

        let req = RequestVoteReq {
            term: self.current_term,
            candidate_id: self.id,
            last_log_index: self.last_log_index(),
            last_log_term: self.last_log_term(),
        };
        self.peers
            .iter()
            .map(|&to| OutgoingRpc::RequestVote {
                to,
                req: req.clone(),
            })
            .collect()
    }

    fn become_leader(&mut self) {
        self.role = Role::Leader;
        self.ticks_since_heartbeat = 0;
        let next = self.last_log_index() + 1;
        self.next_index.clear();
        self.match_index.clear();
        for &peer in &self.peers {
            self.next_index.insert(peer, next);
            self.match_index.insert(peer, 0);
        }
    }

    fn step_down(&mut self, new_term: u64) {
        self.current_term = new_term;
        self.role = Role::Follower;
        self.voted_for = None;
        self.votes_received.clear();
    }

    /// Proposes a batch of storage mutations on the Leader.
    /// Returns `(log_index, OutgoingRpcs)` or `Err` if not Leader.
    pub fn propose(&mut self, entries: Vec<WalEntry>) -> Result<(u64, Vec<OutgoingRpc>)> {
        if self.role != Role::Leader {
            return Err(DbError::FaultInjected("node is not Raft leader"));
        }
        let idx = self.last_log_index() + 1;
        self.log.push(RaftLogEntry {
            index: idx,
            term: self.current_term,
            entries,
        });

        if self.cluster_size() == 1 {
            self.commit_index = idx;
            self.apply_committed()?;
            return Ok((idx, Vec::new()));
        }

        let rpcs = self.build_append_entries_for_all();
        Ok((idx, rpcs))
    }

    fn build_append_entries_for_all(&self) -> Vec<OutgoingRpc> {
        self.peers
            .iter()
            .map(|&peer| {
                let next = *self.next_index.get(&peer).unwrap_or(&1);
                let prev_idx = next.saturating_sub(1);
                let prev_term = self.log_term_at(prev_idx).unwrap_or(0);
                let entries = if (next as usize) < self.log.len() {
                    self.log[next as usize..].to_vec()
                } else {
                    Vec::new()
                };
                OutgoingRpc::AppendEntries {
                    to: peer,
                    req: AppendEntriesReq {
                        term: self.current_term,
                        leader_id: self.id,
                        prev_log_index: prev_idx,
                        prev_log_term: prev_term,
                        entries,
                        leader_commit: self.commit_index,
                    },
                }
            })
            .collect()
    }

    pub fn handle_request_vote(&mut self, req: &RequestVoteReq) -> RequestVoteResp {
        if req.term < self.current_term {
            return RequestVoteResp {
                term: self.current_term,
                vote_granted: false,
            };
        }
        if req.term > self.current_term {
            self.step_down(req.term);
        }

        let can_vote = self.voted_for.is_none() || self.voted_for == Some(req.candidate_id);
        let my_last_term = self.last_log_term();
        let my_last_idx = self.last_log_index();
        let up_to_date = req.last_log_term > my_last_term
            || (req.last_log_term == my_last_term && req.last_log_index >= my_last_idx);

        if can_vote && up_to_date {
            self.voted_for = Some(req.candidate_id);
            self.ticks_since_heartbeat = 0;
            RequestVoteResp {
                term: self.current_term,
                vote_granted: true,
            }
        } else {
            RequestVoteResp {
                term: self.current_term,
                vote_granted: false,
            }
        }
    }

    pub fn handle_request_vote_resp(
        &mut self,
        from: u64,
        resp: RequestVoteResp,
    ) -> Vec<OutgoingRpc> {
        if resp.term > self.current_term {
            self.step_down(resp.term);
            return Vec::new();
        }
        if self.role != Role::Candidate || resp.term != self.current_term || !resp.vote_granted {
            return Vec::new();
        }
        self.votes_received.insert(from);
        if self.votes_received.len() >= self.quorum() {
            self.become_leader();
            return self.build_append_entries_for_all();
        }
        Vec::new()
    }

    pub fn handle_append_entries(
        &mut self,
        req: &AppendEntriesReq,
    ) -> Result<AppendEntriesResp> {
        if req.term < self.current_term {
            return Ok(AppendEntriesResp {
                term: self.current_term,
                success: false,
                match_index: 0,
            });
        }
        if req.term > self.current_term || self.role == Role::Candidate {
            self.step_down(req.term);
        }
        self.ticks_since_heartbeat = 0;

        // Log consistency check (§5.3)
        let Some(local_prev_term) = self.log_term_at(req.prev_log_index) else {
            return Ok(AppendEntriesResp {
                term: self.current_term,
                success: false,
                match_index: self.last_log_index(),
            });
        };
        if local_prev_term != req.prev_log_term {
            // Conflict: drop mismatched suffix from prev_log_index onward.
            self.log.truncate(req.prev_log_index as usize);
            return Ok(AppendEntriesResp {
                term: self.current_term,
                success: false,
                match_index: self.last_log_index(),
            });
        }

        // Append non-conflicting entries
        for entry in &req.entries {
            if let Some(existing_term) = self.log_term_at(entry.index) {
                if existing_term != entry.term {
                    self.log.truncate(entry.index as usize);
                    self.log.push(entry.clone());
                }
            } else {
                self.log.push(entry.clone());
            }
        }

        if req.leader_commit > self.commit_index {
            self.commit_index = req.leader_commit.min(self.last_log_index());
        }
        self.apply_committed()?;

        Ok(AppendEntriesResp {
            term: self.current_term,
            success: true,
            match_index: self.last_log_index(),
        })
    }

    pub fn handle_append_entries_resp(
        &mut self,
        from: u64,
        resp: AppendEntriesResp,
    ) -> Result<()> {
        if resp.term > self.current_term {
            self.step_down(resp.term);
            return Ok(());
        }
        if self.role != Role::Leader || resp.term != self.current_term {
            return Ok(());
        }

        if resp.success {
            let cur_match = self.match_index.get(&from).copied().unwrap_or(0);
            let new_match = cur_match.max(resp.match_index);
            self.match_index.insert(from, new_match);
            self.next_index.insert(from, new_match + 1);

            // Advance commit_index for current-term entries replicated on a majority (§5.4.2).
            let last = self.last_log_index();
            for n in (self.commit_index + 1)..=last {
                if self.log_term_at(n) != Some(self.current_term) {
                    continue;
                }
                let mut replicated = 1usize; // self (Leader)
                for &peer in &self.peers {
                    if self.match_index.get(&peer).copied().unwrap_or(0) >= n {
                        replicated += 1;
                    }
                }
                if replicated >= self.quorum() {
                    self.commit_index = n;
                }
            }
            self.apply_committed()?;
        } else {
            let next = self.next_index.get(&from).copied().unwrap_or(1);
            let decremented = next.saturating_sub(1).max(1);
            self.next_index.insert(from, decremented);
        }
        Ok(())
    }

    fn apply_committed(&mut self) -> Result<()> {
        while self.last_applied < self.commit_index {
            let next_idx = self.last_applied + 1;
            let entries = self.log[next_idx as usize].entries.clone();
            if !entries.is_empty() {
                self.engine.write_batch(&entries)?;
            }
            self.last_applied = next_idx;
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// Deterministic In-Process Raft Cluster Simulator (for Fault/Split-Brain DST)
// -----------------------------------------------------------------------------

pub struct SimulatedRaftCluster {
    pub nodes: BTreeMap<u64, RaftNode>,
    pub crashed: BTreeSet<u64>,
    pub isolated: BTreeSet<u64>,
}

impl SimulatedRaftCluster {
    pub fn new(nodes: Vec<RaftNode>) -> Self {
        let map = nodes.into_iter().map(|n| (n.id, n)).collect();
        Self {
            nodes: map,
            crashed: BTreeSet::new(),
            isolated: BTreeSet::new(),
        }
    }

    pub fn crash_node(&mut self, id: u64) {
        self.crashed.insert(id);
    }

    pub fn recover_node(&mut self, id: u64) {
        self.crashed.remove(&id);
    }

    pub fn partition_node(&mut self, id: u64) {
        self.isolated.insert(id);
    }

    pub fn heal_partition(&mut self, id: u64) {
        self.isolated.remove(&id);
    }

    fn can_communicate(&self, a: u64, b: u64) -> bool {
        !self.crashed.contains(&a)
            && !self.crashed.contains(&b)
            && !self.isolated.contains(&a)
            && !self.isolated.contains(&b)
    }

    pub fn leader_ids(&self) -> Vec<u64> {
        self.nodes
            .values()
            .filter(|n| !self.crashed.contains(&n.id) && n.role == Role::Leader)
            .map(|n| n.id)
            .collect()
    }

    /// Runs `ticks` rounds of election, heartbeats, and log replication.
    pub fn step_ticks(&mut self, ticks: usize) -> Result<()> {
        let ids: Vec<u64> = self.nodes.keys().copied().collect();
        for _ in 0..ticks {
            let mut queue: Vec<(u64, OutgoingRpc)> = Vec::new();
            for &id in &ids {
                if self.crashed.contains(&id) {
                    continue;
                }
                let rpcs = self.nodes.get_mut(&id).unwrap().tick()?;
                for rpc in rpcs {
                    queue.push((id, rpc));
                }
            }
            self.deliver_rpcs(queue)?;
        }
        Ok(())
    }

    /// Submits a write batch to the leader visible to the majority and replicates it.
    pub fn propose_to_leader(&mut self, entries: Vec<WalEntry>, settle_ticks: usize) -> Result<u64> {
        let active_leader = self
            .nodes
            .values()
            .find(|n| {
                !self.crashed.contains(&n.id)
                    && !self.isolated.contains(&n.id)
                    && n.role == Role::Leader
            })
            .map(|n| n.id)
            .ok_or(DbError::FaultInjected("no reachable Raft leader"))?;

        let (idx, rpcs) = self.nodes.get_mut(&active_leader).unwrap().propose(entries)?;
        let queue: Vec<(u64, OutgoingRpc)> = rpcs.into_iter().map(|r| (active_leader, r)).collect();
        self.deliver_rpcs(queue)?;
        self.step_ticks(settle_ticks)?;
        Ok(idx)
    }

    fn deliver_rpcs(&mut self, mut queue: Vec<(u64, OutgoingRpc)>) -> Result<()> {
        while let Some((from, rpc)) = queue.pop() {
            match rpc {
                OutgoingRpc::RequestVote { to, req } => {
                    if !self.can_communicate(from, to) {
                        continue;
                    }
                    let resp = self.nodes.get_mut(&to).unwrap().handle_request_vote(&req);
                    if !self.can_communicate(to, from) {
                        continue;
                    }
                    let followups = self
                        .nodes
                        .get_mut(&from)
                        .unwrap()
                        .handle_request_vote_resp(to, resp);
                    for f in followups {
                        queue.push((from, f));
                    }
                }
                OutgoingRpc::AppendEntries { to, req } => {
                    if !self.can_communicate(from, to) {
                        continue;
                    }
                    let resp = self
                        .nodes
                        .get_mut(&to)
                        .unwrap()
                        .handle_append_entries(&req)?;
                    if !self.can_communicate(to, from) {
                        continue;
                    }
                    self.nodes
                        .get_mut(&from)
                        .unwrap()
                        .handle_append_entries_resp(to, resp)?;
                }
            }
        }
        Ok(())
    }
}

// -----------------------------------------------------------------------------
// Real TCP Peer RPC Wire Codec & Listener (Multi-Process Raft HA)
// -----------------------------------------------------------------------------

const RPC_VOTE_REQ: u8 = 1;
const RPC_VOTE_RESP: u8 = 2;
const RPC_APPEND_REQ: u8 = 3;
const RPC_APPEND_RESP: u8 = 4;

fn encode_append_req(req: &AppendEntriesReq) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&req.term.to_le_bytes());
    b.extend_from_slice(&req.leader_id.to_le_bytes());
    b.extend_from_slice(&req.prev_log_index.to_le_bytes());
    b.extend_from_slice(&req.prev_log_term.to_le_bytes());
    b.extend_from_slice(&req.leader_commit.to_le_bytes());
    b.extend_from_slice(&(req.entries.len() as u32).to_le_bytes());
    for le in &req.entries {
        b.extend_from_slice(&le.index.to_le_bytes());
        b.extend_from_slice(&le.term.to_le_bytes());
        b.extend_from_slice(&(le.entries.len() as u32).to_le_bytes());
        for we in &le.entries {
            b.push(we.op as u8);
            b.extend_from_slice(&we.expires_at_ms.to_le_bytes());
            b.extend_from_slice(&(we.key.len() as u16).to_le_bytes());
            b.extend_from_slice(&(we.value.len() as u32).to_le_bytes());
            b.extend_from_slice(&we.key);
            b.extend_from_slice(&we.value);
        }
    }
    b
}

fn decode_append_req(b: &[u8]) -> Result<AppendEntriesReq> {
    let mut pos = 0usize;
    let term = take_u64(b, &mut pos)?;
    let leader_id = take_u64(b, &mut pos)?;
    let prev_log_index = take_u64(b, &mut pos)?;
    let prev_log_term = take_u64(b, &mut pos)?;
    let leader_commit = take_u64(b, &mut pos)?;
    let count = take_u32(b, &mut pos)? as usize;

    let mut entries = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let index = take_u64(b, &mut pos)?;
        let eterm = take_u64(b, &mut pos)?;
        let wcount = take_u32(b, &mut pos)? as usize;
        let mut w_entries = Vec::with_capacity(wcount.min(1024));
        for _ in 0..wcount {
            let op_b = *b.get(pos).ok_or(DbError::CorruptWal {
                offset: pos as u64,
                reason: "truncated Raft RPC op",
            })?;
            pos += 1;
            let op = match op_b {
                1 => WalOp::Put,
                2 => WalOp::Delete,
                _ => {
                    return Err(DbError::CorruptWal {
                        offset: pos as u64,
                        reason: "invalid Raft WalOp",
                    })
                }
            };
            let expires_at_ms = take_u64(b, &mut pos)?;
            let klen = take_u16(b, &mut pos)? as usize;
            let vlen = take_u32(b, &mut pos)? as usize;
            if pos + klen + vlen > b.len() {
                return Err(DbError::CorruptWal {
                    offset: pos as u64,
                    reason: "truncated Raft payload",
                });
            }
            let key = b[pos..pos + klen].to_vec();
            pos += klen;
            let value = b[pos..pos + vlen].to_vec();
            pos += vlen;
            w_entries.push(WalEntry {
                op,
                key,
                value,
                expires_at_ms,
            });
        }
        entries.push(RaftLogEntry {
            index,
            term: eterm,
            entries: w_entries,
        });
    }
    Ok(AppendEntriesReq {
        term,
        leader_id,
        prev_log_index,
        prev_log_term,
        entries,
        leader_commit,
    })
}

fn take_u16(b: &[u8], pos: &mut usize) -> Result<u16> {
    if *pos + 2 > b.len() {
        return Err(DbError::CorruptWal {
            offset: *pos as u64,
            reason: "EOF u16",
        });
    }
    let v = u16::from_le_bytes(b[*pos..*pos + 2].try_into().unwrap());
    *pos += 2;
    Ok(v)
}

fn take_u32(b: &[u8], pos: &mut usize) -> Result<u32> {
    if *pos + 4 > b.len() {
        return Err(DbError::CorruptWal {
            offset: *pos as u64,
            reason: "EOF u32",
        });
    }
    let v = u32::from_le_bytes(b[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    Ok(v)
}

fn take_u64(b: &[u8], pos: &mut usize) -> Result<u64> {
    if *pos + 8 > b.len() {
        return Err(DbError::CorruptWal {
            offset: *pos as u64,
            reason: "EOF u64",
        });
    }
    let v = u64::from_le_bytes(b[*pos..*pos + 8].try_into().unwrap());
    *pos += 8;
    Ok(v)
}

/// Starts a TCP Raft peer RPC listener for a `RaftNode`.
pub fn start_raft_peer_server(
    bind_addr: &str,
    node: Arc<Mutex<RaftNode>>,
) -> Result<ServerHandle> {
    let listener = TcpListener::bind(bind_addr)?;
    let local_addr = listener.local_addr()?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let sd = shutdown.clone();

    let join = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if sd.load(Ordering::SeqCst) {
                break;
            }
            let n = node.clone();
            thread::spawn(move || {
                let _ = handle_raft_rpc_conn(stream, n);
            });
        }
    });

    Ok(ServerHandle::new(local_addr, shutdown, join))
}

/// Sends a `RequestVote` RPC over TCP to a peer node.
pub fn send_request_vote_tcp(addr: &str, req: &RequestVoteReq) -> Result<RequestVoteResp> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut payload = Vec::with_capacity(32);
    payload.extend_from_slice(&req.term.to_le_bytes());
    payload.extend_from_slice(&req.candidate_id.to_le_bytes());
    payload.extend_from_slice(&req.last_log_index.to_le_bytes());
    payload.extend_from_slice(&req.last_log_term.to_le_bytes());
    write_rpc_frame(&mut s, RPC_VOTE_REQ, &payload)?;

    let (kind, body) = read_rpc_frame(&mut s)?;
    if kind != RPC_VOTE_RESP || body.len() < 9 {
        return Err(DbError::CorruptWal {
            offset: 0,
            reason: "invalid RequestVoteResp",
        });
    }
    Ok(RequestVoteResp {
        term: u64::from_le_bytes(body[0..8].try_into().unwrap()),
        vote_granted: body[8] != 0,
    })
}

/// Sends an `AppendEntries` RPC over TCP to a peer node.
pub fn send_append_entries_tcp(addr: &str, req: &AppendEntriesReq) -> Result<AppendEntriesResp> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(2)))?;
    let payload = encode_append_req(req);
    write_rpc_frame(&mut s, RPC_APPEND_REQ, &payload)?;

    let (kind, body) = read_rpc_frame(&mut s)?;
    if kind != RPC_APPEND_RESP || body.len() < 17 {
        return Err(DbError::CorruptWal {
            offset: 0,
            reason: "invalid AppendEntriesResp",
        });
    }
    Ok(AppendEntriesResp {
        term: u64::from_le_bytes(body[0..8].try_into().unwrap()),
        success: body[8] != 0,
        match_index: u64::from_le_bytes(body[9..17].try_into().unwrap()),
    })
}

fn handle_raft_rpc_conn(mut s: TcpStream, node: Arc<Mutex<RaftNode>>) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    let (kind, body) = read_rpc_frame(&mut s)?;
    match kind {
        RPC_VOTE_REQ if body.len() >= 32 => {
            let req = RequestVoteReq {
                term: u64::from_le_bytes(body[0..8].try_into().unwrap()),
                candidate_id: u64::from_le_bytes(body[8..16].try_into().unwrap()),
                last_log_index: u64::from_le_bytes(body[16..24].try_into().unwrap()),
                last_log_term: u64::from_le_bytes(body[24..32].try_into().unwrap()),
            };
            let resp = node.lock().unwrap().handle_request_vote(&req);
            let mut out = Vec::with_capacity(9);
            out.extend_from_slice(&resp.term.to_le_bytes());
            out.push(u8::from(resp.vote_granted));
            write_rpc_frame(&mut s, RPC_VOTE_RESP, &out)?;
        }
        RPC_APPEND_REQ => {
            let req = decode_append_req(&body)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
            let resp = node
                .lock()
                .unwrap()
                .handle_append_entries(&req)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let mut out = Vec::with_capacity(17);
            out.extend_from_slice(&resp.term.to_le_bytes());
            out.push(u8::from(resp.success));
            out.extend_from_slice(&resp.match_index.to_le_bytes());
            write_rpc_frame(&mut s, RPC_APPEND_RESP, &out)?;
        }
        _ => {}
    }
    Ok(())
}

fn write_rpc_frame(s: &mut TcpStream, kind: u8, payload: &[u8]) -> std::io::Result<()> {
    s.write_all(&[kind])?;
    s.write_all(&(payload.len() as u32).to_be_bytes())?;
    s.write_all(payload)?;
    s.flush()
}

fn read_rpc_frame(s: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 5];
    s.read_exact(&mut hdr)?;
    let kind = hdr[0];
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    if len > 16 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Raft RPC payload too large",
        ));
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body)?;
    Ok((kind, body))
}
