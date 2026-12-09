//! CLI commands. Each is a thin layer: args → engine → output.

pub mod apps;
pub mod clean;
pub mod disable;
pub mod emptytrash;
pub mod resources;
pub mod restoreclean;
pub mod scan;
pub mod whitelist;
