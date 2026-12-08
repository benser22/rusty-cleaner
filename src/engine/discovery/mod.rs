//! Generic discovery engines: they find junk no catalog rule names.
//! Every engine is read-only and returns plain `Finding`s whose
//! assessment never reaches `Safe`.

pub mod caches;
pub mod game_caches;
pub mod installers;
pub mod logs;
pub mod orphans;
pub mod projects;
pub mod shortcuts;
pub mod startup;
pub mod system;
pub mod versions;
