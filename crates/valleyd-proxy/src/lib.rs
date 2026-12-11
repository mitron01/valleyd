//! Local Lidgren Gen3 MITM proxy and `.vcap` diagnostic toolkit (`M1.6`).
//!
//! Provides transparent lossless UDP passthrough recording (`record`), human-readable and JSON
//! inspection of `.vcap` streams (`inspect`), and timed or immediate UDP replay (`replay`).

pub mod analyzer;
pub mod cli;
pub mod inspector;
pub mod recorder;
pub mod replayer;
