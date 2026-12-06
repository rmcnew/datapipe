// Use the README.md for top-level documentation
#![doc = include_str!("../README.md")]

pub mod args;
pub mod config;
pub mod crypto_provider;
pub mod datapipe_types;
pub mod encryption;
pub mod engine;
pub mod file_reader;
pub mod file_writer;
pub mod http_reader;
pub mod http_writer;
pub mod https_reader;
pub mod https_writer;
pub mod iroh_listen_reader;
pub mod iroh_reader_writer;
pub mod logger;
pub mod metrics;
pub mod parameters;
pub mod reader;
pub mod stdin_reader;
pub mod stdout_writer;
pub mod tcp_listen_reader;
pub mod tcp_reader_writer;
pub mod tls_listen_reader;
pub mod tls_reader_writer;
pub mod udp_reader;
pub mod udp_writer;
pub mod utilities;
pub mod writer;

#[cfg(feature = "gui")]
pub mod gui;
