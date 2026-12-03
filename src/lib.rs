//! rusty-cleaner: Windows leftover detection engine, CLI and Win98 GUI.
//!
//! Layers and allowed dependencies (one direction only):
//! `cli` and `gui` → `engine` → `domain` + `ports`; `storage` → `domain`.
//! The engine never reads environment variables or the clock directly:
//! everything is injected by `cli` or `gui` through `ports`.
#![deny(unsafe_code)]

pub mod cli;
pub mod domain;
pub mod engine;
pub mod error;
pub mod gui;
pub mod ports;
pub mod presentation;
pub mod storage;
pub mod util;
