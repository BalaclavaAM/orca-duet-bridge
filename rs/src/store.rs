//! SQLite open that tolerates several processes starting at once.

use std::{fs, os::unix::fs::PermissionsExt, path::Path, thread::sleep, time::Duration};

use rusqlite::{Connection, ErrorCode};

fn busy(e: &rusqlite::Error) -> bool {
    matches!(e.sqlite_error_code(), Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked))
}

/// Open `path` in WAL mode and apply `schema`. Switching to WAL and creating
/// tables need an exclusive lock that the busy handler does not always wait
/// for, so those two steps are retried explicitly.
pub fn open(path: &Path, schema: &str, full_sync: bool) -> anyhow::Result<Connection> {
    crate::config::ensure_dirs()?;
    let c = Connection::open(path)?;
    c.busy_timeout(Duration::from_secs(10))?;
    let mut attempt = 0;
    loop {
        let res = (|| -> rusqlite::Result<()> {
            let mode: String = c.pragma_query_value(None, "journal_mode", |r| r.get(0))?;
            if !mode.eq_ignore_ascii_case("wal") {
                c.pragma_update(None, "journal_mode", "WAL")?;
            }
            c.execute_batch(schema)
        })();
        match res {
            Ok(()) => break,
            Err(e) if busy(&e) && attempt < 100 => {
                attempt += 1;
                sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e.into()),
        }
    }
    // The directory is already 0700; keep the files private on their own too.
    for suffix in ["", "-wal", "-shm"] {
        let mut f = path.as_os_str().to_owned();
        f.push(suffix);
        let _ = fs::set_permissions(Path::new(&f), fs::Permissions::from_mode(0o600));
    }
    if full_sync {
        c.pragma_update(None, "synchronous", "FULL")?;
    }
    Ok(c)
}
