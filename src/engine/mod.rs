//! Detection and cleaning engine. Receives injected contexts; never touches
//! neither the environment nor the system clock.

pub mod actions;
pub mod advice;
pub mod analysis;
pub mod cleaner;
pub mod deep;
pub mod disable;
pub mod discovery;
pub mod duplicates;
pub mod inventory;
pub mod leftovers;
pub mod monitor;
pub mod presets;
pub mod protect;
pub mod restore_clean;
pub mod safety;
pub mod scanner;
pub mod score;
pub mod session;
pub mod shortcut;
pub mod sniff;
