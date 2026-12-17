//! RustRam core: data models, process categories, risk rules,
//! protected lists, sanitization and SQLite storage.

pub mod config;
pub mod model;
pub mod protect;
pub mod risk;
pub mod rules;
pub mod sanitize;
pub mod secrets;
pub mod storage;

pub use config::*;
pub use model::*;
pub use protect::*;
pub use risk::*;
pub use rules::*;
pub use sanitize::*;
pub use secrets::*;
pub use storage::Store;

/// Unix timestamp in seconds.
pub fn now_ts() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Format bytes for humans (Russian short units).
pub fn fmt_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let mut value = bytes as f64;
    let mut idx = 0;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{} {}", bytes, UNITS[0])
    } else {
        format!("{:.1} {}", value, UNITS[idx])
    }
}
