//! Multi-instance horizontal scaling & high-availability cluster subsystem:
//! - `replication`: Real-time WAL streaming replication (Primary -> Followers),
//!   term fencing, SyncQuorum (RPO=0) & Async modes, read-replica offloading, and failover promotion.
//! - `topology`: Durable CRC32C cluster topology & virtual-bucket ownership store (`cluster-topo.bin`).
//! - `shard`: Elastic horizontal sharding router (Virtual Buckets / Hash / Modulo),
//!   mTLS + RBAC hardened `ShardEndpoint`, online double-entry bucket resharding/rebalancing,
//!   automatic Primary -> Follower failover, and crash-safe durable 2PC cross-shard coordinator.
//! - `router`: Dedicated `anvil-router` HTTP/TLS/RBAC proxy gateway with background 2PC recovery
//!   and automated shard health/failover monitoring.

pub mod replication;
pub mod router;
pub mod shard;
pub mod topology;
