//! Detection and cleaning engine. Receives injected contexts; never touches
//! neither the environment nor the system clock.

pub mod cleaner;
pub mod deep;
pub mod find;
pub mod safety;
pub mod scanner;
pub mod shortcut;
