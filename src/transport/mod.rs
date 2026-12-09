//! The RDMA transport: libfabric services, the config, and the
//! per-client sessions from `BLOB.RDMA_HELLO`. Transport never calls storage or the
//! data type. The engine hands transport buffers and awaits results.

pub mod config;
pub mod fabric;
pub mod operand;
pub mod session;

pub use fabric::{commit, fabric, shutdown, Fabric};
pub use session::Session;
