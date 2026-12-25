//! Persistent durable storage engine: deterministic binary codec,
//! segmented hardware-CRC32C + SHA-256 hash-chained WAL, atomic snapshots,
//! and beyond-RAM immutable Cold SSTable archive with Bloom filters.

pub mod codec;
pub mod cold_store;
pub mod snapshot;
pub mod wal;
