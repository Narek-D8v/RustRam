//! Recycle-bin deletion with a COM-safe retry on Windows.
//!
//! `trash` initialises COM on the calling thread. Tauri command threads can
//! already be initialised in a different apartment, which makes the first
//! attempt fail with a raw Windows code (for example 301). Retrying on a
//! fresh thread gives `trash` a clean apartment without blocking the UI.

use std::path::Path;

pub fn recycle(path: &Path) -> Result<(), String> {
    match trash::delete(path) {
        Ok(()) => Ok(()),
        Err(first) => {
            let first_msg = format!("{:?}", first);
            #[cfg(windows)]
            {
                let target = path.to_path_buf();
                let retry = std::thread::spawn(move || trash::delete(&target).map_err(|e| format!("{:?}", e))).join();
                match retry {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(second)) => Err(format!("{}; повтор в отдельном потоке: {}", first_msg, second)),
                    Err(_) => Err(format!("{}; повтор в отдельном потоке прерван", first_msg)),
                }
            }
            #[cfg(not(windows))]
            {
                Err(first_msg)
            }
        }
    }
}
