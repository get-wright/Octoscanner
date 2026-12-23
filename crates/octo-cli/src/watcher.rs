//! Strictly OSI-permissive filesystem watchers (`inotify` via `libc` on Linux,
//! portable mtime+size+content-hash polling fallback everywhere else).
//!
//! Deliberately avoids `notify` (`CC0-1.0` is not OSI-approved).

use crate::engine::{FileWatchAdapter, WatchEvent};
use octo_lang::normalize_rel_path;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// Default polling interval used by [`PollingWatcher`] when falling back or on non-Linux hosts.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Maximum bytes hashed per file by [`PollingWatcher`]; larger files fall back to size + mtime.
const MAX_POLL_HASH_BYTES: u64 = 2 * 1024 * 1024;

/// Maximum sleep/poll slice so `SIGINT`/`SIGTERM` wake-up stays responsive.
const CANCEL_POLL_SLICE: Duration = Duration::from_millis(50);

/// Raw filesystem change event carrying absolute/canonical paths before routing to rules,
/// ignore files, metadata files, or `WorkspaceEngine` target paths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RawWatchEvent {
    Created(PathBuf),
    Modified(PathBuf),
    Deleted(PathBuf),
    Renamed { from: PathBuf, to: PathBuf },
    Overflow,
}

/// Narrow OS watcher backend seam.
pub trait RawFileWatcher {
    /// Blocks up to `timeout` (or until `cancel` is set) and returns any events observed.
    fn wait_for_events(&mut self, timeout: Duration, cancel: &AtomicBool) -> Vec<RawWatchEvent>;

    /// Flushes any unpaired move cookies at the end of a debounce window.
    fn flush_pending(&mut self) -> Vec<RawWatchEvent> {
        Vec::new()
    }

    /// Returns a human-readable backend label (`"inotify"` or `"poll"`).
    fn backend_name(&self) -> &'static str;

    /// Returns `true` if a native backend encountered fatal watch-limit exhaustion at runtime
    /// and the caller should swap to [`PollingWatcher`].
    fn needs_polling_fallback(&self) -> bool {
        false
    }
}

/// Adapter mapping a [`RawFileWatcher`] rooted at `base_dir` to [`FileWatchAdapter`].
pub struct OsWatchAdapter {
    watcher: Box<dyn RawFileWatcher>,
    roots: Vec<PathBuf>,
    base_dir: PathBuf,
    poll_interval: Duration,
    poll_timeout: Duration,
    cancel: std::sync::Arc<AtomicBool>,
    pending_overflow: bool,
}

impl OsWatchAdapter {
    /// Creates an [`OsWatchAdapter`] wrapping `watcher` relative to `base_dir`.
    pub fn new(
        watcher: Box<dyn RawFileWatcher>,
        roots: Vec<PathBuf>,
        base_dir: PathBuf,
        poll_interval: Duration,
        poll_timeout: Duration,
        cancel: std::sync::Arc<AtomicBool>,
    ) -> Self {
        Self {
            watcher,
            roots,
            base_dir: fs::canonicalize(&base_dir).unwrap_or(base_dir),
            poll_interval,
            poll_timeout,
            cancel,
            pending_overflow: false,
        }
    }

    /// Returns the active watcher backend name (`"inotify"` or `"poll"`).
    pub fn backend_name(&self) -> &'static str {
        self.watcher.backend_name()
    }

    /// Waits up to `timeout` for raw filesystem events, automatically swapping to
    /// [`PollingWatcher`] if a native backend exhausts watch limits at runtime.
    pub fn wait_raw(&mut self, timeout: Duration) -> Vec<RawWatchEvent> {
        let mut events = self.watcher.wait_for_events(timeout, &self.cancel);
        if self.watcher.needs_polling_fallback() {
            eprintln!("warning: native file watcher exhausted OS limits; falling back to polling");
            self.watcher = Box::new(PollingWatcher::new(&self.roots, self.poll_interval));
            self.pending_overflow = true;
        }
        if self.pending_overflow {
            self.pending_overflow = false;
            events.push(RawWatchEvent::Overflow);
        }
        events
    }

    /// Flushes any unpaired move cookies queued by the underlying backend.
    pub fn flush_raw(&mut self) -> Vec<RawWatchEvent> {
        self.watcher.flush_pending()
    }

    /// Converts an absolute/canonical path to a normalized relative path under `base_dir`.
    pub fn to_rel(&self, path: &Path) -> Option<String> {
        let rel = path.strip_prefix(&self.base_dir).ok()?;
        let s = rel.to_string_lossy();
        let norm = if std::path::MAIN_SEPARATOR == '\\' {
            normalize_rel_path(&s.replace('\\', "/"))
        } else {
            normalize_rel_path(&s)
        };
        if norm.is_empty() { None } else { Some(norm) }
    }
}

impl FileWatchAdapter for OsWatchAdapter {
    fn drain_events(&mut self) -> Vec<WatchEvent> {
        let mut raw = self.wait_raw(self.poll_timeout);
        raw.extend(self.flush_raw());
        let mut out = Vec::with_capacity(raw.len());
        for ev in raw {
            match ev {
                RawWatchEvent::Overflow => out.push(WatchEvent::Overflow),
                RawWatchEvent::Created(p) => {
                    if let Some(rel) = self.to_rel(&p) {
                        out.push(WatchEvent::Created(rel));
                    }
                }
                RawWatchEvent::Modified(p) => {
                    if let Some(rel) = self.to_rel(&p) {
                        out.push(WatchEvent::Modified(rel));
                    }
                }
                RawWatchEvent::Deleted(p) => {
                    if let Some(rel) = self.to_rel(&p) {
                        out.push(WatchEvent::Deleted(rel));
                    }
                }
                RawWatchEvent::Renamed { from, to } => match (self.to_rel(&from), self.to_rel(&to))
                {
                    (Some(f), Some(t)) => out.push(WatchEvent::Renamed { from: f, to: t }),
                    (Some(f), None) => out.push(WatchEvent::Deleted(f)),
                    (None, Some(t)) => out.push(WatchEvent::Created(t)),
                    (None, None) => {}
                },
            }
        }
        out
    }
}

/// Opens the best available strictly OSI-permissive OS watcher for `roots`.
///
/// On Linux (unless `force_polling` is `true`), tries native `inotify` via `libc` and
/// automatically falls back to [`PollingWatcher`] with a warning on `stderr` if `inotify`
/// fails to initialize or hits OS watch limits (`EMFILE`/`ENOSPC`).
pub fn open_os_watcher(
    roots: &[PathBuf],
    poll_interval: Duration,
    force_polling: bool,
) -> Box<dyn RawFileWatcher> {
    #[cfg(target_os = "linux")]
    {
        if !force_polling {
            match InotifyWatcher::new(roots) {
                Ok(w) => return Box::new(w),
                Err(err) => {
                    eprintln!(
                        "warning: inotify watcher unavailable ({err}); falling back to polling watcher"
                    );
                }
            }
        }
    }
    let _ = force_polling;
    Box::new(PollingWatcher::new(roots, poll_interval))
}

// =============================================================================
// Portable mtime + size + content-hash polling fallback
// =============================================================================

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileFingerprint {
    len: u64,
    mtime: Option<SystemTime>,
    hash: Option<u64>,
}

/// Portable mtime + size + content-hash polling file watcher.
pub struct PollingWatcher {
    roots: Vec<PathBuf>,
    poll_interval: Duration,
    snapshot: Snapshot,
}

impl PollingWatcher {
    /// Creates a new [`PollingWatcher`] seeded with the current snapshot of `roots`.
    pub fn new(roots: &[PathBuf], poll_interval: Duration) -> Self {
        let canonical_roots = normalize_roots(roots);
        let snapshot = scan_snapshot(&canonical_roots);
        Self {
            roots: canonical_roots,
            poll_interval: poll_interval.max(Duration::from_millis(10)),
            snapshot,
        }
    }

    /// Immediately diffs the current filesystem state against the previous snapshot.
    pub fn poll_now(&mut self) -> Vec<RawWatchEvent> {
        let mut current = scan_snapshot(&self.roots);
        let mut events = Vec::new();

        // Files that cannot be listed have not been deleted: carry them over and ask for a
        // full reconciliation, which reports the listing error.
        if current.unreadable != self.snapshot.unreadable {
            events.push(RawWatchEvent::Overflow);
        }
        for (path, old_fp) in &self.snapshot.files {
            if current.unreadable.iter().any(|dir| path.starts_with(dir)) {
                current.files.entry(path.clone()).or_insert(*old_fp);
            }
        }

        for (path, old_fp) in &self.snapshot.files {
            match current.files.get(path) {
                None => events.push(RawWatchEvent::Deleted(path.clone())),
                Some(new_fp) if new_fp != old_fp => {
                    events.push(RawWatchEvent::Modified(path.clone()));
                }
                Some(_) => {}
            }
        }
        for path in current.files.keys() {
            if !self.snapshot.files.contains_key(path) {
                events.push(RawWatchEvent::Created(path.clone()));
            }
        }

        self.snapshot = current;
        events
    }
}

impl RawFileWatcher for PollingWatcher {
    fn wait_for_events(&mut self, timeout: Duration, cancel: &AtomicBool) -> Vec<RawWatchEvent> {
        let deadline = Instant::now() + timeout;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Vec::new();
            }
            let events = self.poll_now();
            if !events.is_empty() {
                return events;
            }
            let now = Instant::now();
            if now >= deadline {
                return Vec::new();
            }
            let sleep_for = (deadline - now)
                .min(self.poll_interval)
                .min(CANCEL_POLL_SLICE);
            std::thread::sleep(sleep_for);
        }
    }

    fn backend_name(&self) -> &'static str {
        "poll"
    }
}

fn normalize_roots(roots: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: BTreeSet<PathBuf> = BTreeSet::new();
    for root in roots {
        let canon = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        out.insert(canon);
    }
    out.into_iter().collect()
}

#[derive(Default)]
struct Snapshot {
    files: BTreeMap<PathBuf, FileFingerprint>,
    /// Directories whose contents could not be listed.
    unreadable: BTreeSet<PathBuf>,
}

fn scan_snapshot(roots: &[PathBuf]) -> Snapshot {
    let mut out = Snapshot::default();
    for root in roots {
        let Ok(meta) = fs::metadata(root) else {
            continue;
        };
        if meta.is_file() {
            if let Some(fp) = fingerprint_file(root, &meta) {
                out.files.insert(root.clone(), fp);
            }
        } else if meta.is_dir() {
            walk_snapshot_dir(root, &mut out);
        }
    }
    out
}

fn walk_snapshot_dir(dir: &Path, out: &mut Snapshot) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            if err.kind() != io::ErrorKind::NotFound {
                out.unreadable.insert(dir.to_path_buf());
            }
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.file_name().and_then(|s| s.to_str()) == Some(".git") {
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            walk_snapshot_dir(&path, out);
        } else if ft.is_file() {
            match entry.metadata() {
                Ok(meta) => {
                    if let Some(fp) = fingerprint_file(&path, &meta) {
                        out.files.insert(path, fp);
                    }
                }
                Err(err) if err.kind() != io::ErrorKind::NotFound => {
                    out.unreadable.insert(dir.to_path_buf());
                }
                Err(_) => {}
            }
        }
    }
}

fn fingerprint_file(path: &Path, meta: &fs::Metadata) -> Option<FileFingerprint> {
    let len = meta.len();
    let mtime = meta.modified().ok();
    let hash = if len <= MAX_POLL_HASH_BYTES {
        hash_file_fnv1a(path).ok()
    } else {
        None
    };
    Some(FileFingerprint { len, mtime, hash })
}

fn hash_file_fnv1a(path: &Path) -> io::Result<u64> {
    let mut file = fs::File::open(path)?;
    let mut buf = [0u8; 8192];
    let mut h: u64 = 0xcbf29ce484222325;
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > MAX_POLL_HASH_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file grew past polling hash cap",
            ));
        }
        for &b in &buf[..n] {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
    }
    Ok(h)
}

// =============================================================================
// Linux native `inotify` watcher using `libc` (`MIT OR Apache-2.0`)
// =============================================================================

#[cfg(target_os = "linux")]
mod linux_inotify {
    use super::{CANCEL_POLL_SLICE, RawFileWatcher, RawWatchEvent};
    use rustc_hash::FxHashMap;
    use std::collections::BTreeSet;
    use std::ffi::{CString, OsStr};
    use std::fs;
    use std::io;
    use std::mem::size_of;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    const WATCH_MASK: u32 = libc::IN_MODIFY
        | libc::IN_CLOSE_WRITE
        | libc::IN_CREATE
        | libc::IN_DELETE
        | libc::IN_MOVED_FROM
        | libc::IN_MOVED_TO
        | libc::IN_ATTRIB
        | libc::IN_DELETE_SELF
        | libc::IN_MOVE_SELF;

    #[repr(C, align(8))]
    struct EventBuf([u8; 64 * 1024]);

    /// Thin, safe Linux `inotify` watcher backed solely by `libc` (`MIT OR Apache-2.0`).
    pub struct InotifyWatcher {
        fd: libc::c_int,
        wd_to_path: FxHashMap<libc::c_int, PathBuf>,
        path_to_wd: FxHashMap<PathBuf, libc::c_int>,
        root_dirs: BTreeSet<PathBuf>,
        /// Roots watched recursively (file roots only watch their parent directory).
        tree_roots: Vec<PathBuf>,
        pending_moves: FxHashMap<u32, PendingMove>,
        fallback_needed: bool,
    }

    /// A `IN_MOVED_FROM` still waiting for its `IN_MOVED_TO`.
    struct PendingMove {
        path: PathBuf,
        is_dir: bool,
        /// Watches of a moved directory tree, as `(wd, path relative to the moved directory)`.
        /// A rename keeps them valid; a move out of the watched tree drops them.
        watches: Vec<(libc::c_int, PathBuf)>,
    }

    impl InotifyWatcher {
        /// Initializes an `inotify` instance and recursively watches all `roots`.
        ///
        /// File roots watch their parent directory so atomic temp-file + rename saves are
        /// always observed.
        pub fn new(roots: &[PathBuf]) -> io::Result<Self> {
            let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut watcher = Self {
                fd,
                wd_to_path: FxHashMap::default(),
                path_to_wd: FxHashMap::default(),
                root_dirs: BTreeSet::new(),
                tree_roots: Vec::new(),
                pending_moves: FxHashMap::default(),
                fallback_needed: false,
            };

            for root in roots {
                let canon = fs::canonicalize(root).unwrap_or_else(|_| root.clone());
                match fs::metadata(&canon) {
                    Ok(meta) if meta.is_dir() => {
                        watcher.root_dirs.insert(canon.clone());
                        watcher.tree_roots.push(canon.clone());
                        watcher.add_watch_recursive(&canon, false, &mut Vec::new())?;
                    }
                    Ok(_) => {
                        let parent = canon
                            .parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .unwrap_or_else(|| Path::new("."));
                        watcher.root_dirs.insert(parent.to_path_buf());
                        watcher.add_watch_dir(parent)?;
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        // Watch nearest existing parent so creation is picked up.
                        if let Some(parent) = canon.parent()
                            && parent.exists()
                        {
                            watcher.add_watch_dir(parent)?;
                        }
                    }
                    Err(err) => return Err(err),
                }
            }

            Ok(watcher)
        }

        fn add_watch_dir(&mut self, dir: &Path) -> io::Result<()> {
            if self.path_to_wd.contains_key(dir) {
                return Ok(());
            }
            let c_path = CString::new(dir.as_os_str().as_bytes()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte")
            })?;
            let wd = unsafe { libc::inotify_add_watch(self.fd, c_path.as_ptr(), WATCH_MASK) };
            if wd < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOENT) {
                    return Ok(());
                }
                return Err(err);
            }
            let owned = dir.to_path_buf();
            self.wd_to_path.insert(wd, owned.clone());
            self.path_to_wd.insert(owned, wd);
            Ok(())
        }

        fn add_watch_recursive(
            &mut self,
            dir: &Path,
            emit_existing_files: bool,
            out: &mut Vec<RawWatchEvent>,
        ) -> io::Result<()> {
            if dir.file_name().and_then(|s| s.to_str()) == Some(".git") {
                return Ok(());
            }
            self.add_watch_dir(dir)?;
            let entries = match fs::read_dir(dir) {
                Ok(e) => e,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(err),
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.file_name().and_then(|s| s.to_str()) == Some(".git") {
                    continue;
                }
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_dir() {
                    self.add_watch_recursive(&path, emit_existing_files, out)?;
                } else if ft.is_file() && emit_existing_files {
                    out.push(RawWatchEvent::Created(path));
                }
            }
            Ok(())
        }

        fn handle_new_dir(&mut self, dir: &Path, out: &mut Vec<RawWatchEvent>) {
            if let Err(err) = self.add_watch_recursive(dir, true, out)
                && matches!(
                    err.raw_os_error(),
                    Some(libc::ENOSPC | libc::EMFILE | libc::ENFILE)
                )
            {
                self.fallback_needed = true;
                out.push(RawWatchEvent::Overflow);
            }
        }

        fn drain_nonblocking(&mut self, out: &mut Vec<RawWatchEvent>) {
            let mut buf = EventBuf([0u8; 64 * 1024]);
            let hdr_size = size_of::<libc::inotify_event>();

            loop {
                let n = unsafe {
                    libc::read(
                        self.fd,
                        buf.0.as_mut_ptr().cast::<libc::c_void>(),
                        buf.0.len(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::WouldBlock {
                        break;
                    }
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }
                if n == 0 {
                    break;
                }

                let total = n as usize;
                let mut offset = 0usize;
                while offset + hdr_size <= total {
                    let ev = unsafe {
                        std::ptr::read_unaligned(
                            buf.0.as_ptr().add(offset).cast::<libc::inotify_event>(),
                        )
                    };
                    let name_len = ev.len as usize;
                    let next_offset = offset.saturating_add(hdr_size).saturating_add(name_len);
                    if next_offset > total {
                        break;
                    }

                    let name_bytes = if name_len > 0 {
                        let raw = &buf.0[offset + hdr_size..offset + hdr_size + name_len];
                        let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                        &raw[..nul]
                    } else {
                        &[]
                    };

                    self.process_event(&ev, name_bytes, out);
                    offset = next_offset;
                }
            }
        }

        fn process_event(
            &mut self,
            ev: &libc::inotify_event,
            name_bytes: &[u8],
            out: &mut Vec<RawWatchEvent>,
        ) {
            let mask = ev.mask;
            if (mask & libc::IN_Q_OVERFLOW) != 0 {
                out.push(RawWatchEvent::Overflow);
                return;
            }

            if (mask & libc::IN_IGNORED) != 0 {
                self.forget_watch(ev.wd);
                return;
            }

            let Some(base_dir) = self.wd_to_path.get(&ev.wd).cloned() else {
                return;
            };

            let is_dir = (mask & libc::IN_ISDIR) != 0;
            let full_path = if !name_bytes.is_empty() {
                base_dir.join(OsStr::from_bytes(name_bytes))
            } else {
                base_dir.clone()
            };

            if (mask & (libc::IN_DELETE_SELF | libc::IN_MOVE_SELF)) != 0 {
                let is_root = self.root_dirs.contains(&base_dir);
                // A directory moved below a watched parent keeps its watch: the parent's
                // `IN_MOVED_FROM`/`IN_MOVED_TO` pair already updated or detached it.
                let renamed_in_tree = (mask & libc::IN_DELETE_SELF) == 0
                    && !is_root
                    && base_dir
                        .parent()
                        .is_some_and(|p| self.path_to_wd.contains_key(p));
                if !renamed_in_tree {
                    self.forget_watch(ev.wd);
                    if is_root {
                        out.push(RawWatchEvent::Overflow);
                    }
                }
                return;
            }

            if (mask & libc::IN_MOVED_FROM) != 0 {
                if ev.cookie != 0 {
                    let watches = if is_dir {
                        self.detach_dir_watches(&full_path)
                    } else {
                        Vec::new()
                    };
                    self.pending_moves.insert(
                        ev.cookie,
                        PendingMove {
                            path: full_path,
                            is_dir,
                            watches,
                        },
                    );
                } else if !is_dir {
                    out.push(RawWatchEvent::Deleted(full_path));
                }
                return;
            }

            if (mask & libc::IN_MOVED_TO) != 0 {
                if ev.cookie != 0
                    && let Some(moved) = self.pending_moves.remove(&ev.cookie)
                {
                    if moved.is_dir || is_dir {
                        for (wd, suffix) in moved.watches {
                            let path = if suffix.as_os_str().is_empty() {
                                full_path.clone()
                            } else {
                                full_path.join(suffix)
                            };
                            self.wd_to_path.insert(wd, path.clone());
                            self.path_to_wd.insert(path, wd);
                        }
                        self.handle_new_dir(&full_path, out);
                        out.push(RawWatchEvent::Overflow);
                    } else {
                        out.push(RawWatchEvent::Renamed {
                            from: moved.path,
                            to: full_path,
                        });
                    }
                } else if is_dir {
                    self.handle_new_dir(&full_path, out);
                    out.push(RawWatchEvent::Overflow);
                } else {
                    out.push(RawWatchEvent::Created(full_path));
                }
                return;
            }

            if (mask & libc::IN_CREATE) != 0 {
                if is_dir {
                    self.handle_new_dir(&full_path, out);
                } else {
                    out.push(RawWatchEvent::Created(full_path));
                }
                return;
            }

            if (mask & libc::IN_DELETE) != 0 {
                if is_dir {
                    self.remove_dir_watches_under(&full_path);
                    out.push(RawWatchEvent::Overflow);
                } else {
                    out.push(RawWatchEvent::Deleted(full_path));
                }
                return;
            }

            if (mask & (libc::IN_MODIFY | libc::IN_CLOSE_WRITE | libc::IN_ATTRIB)) != 0 && !is_dir {
                out.push(RawWatchEvent::Modified(full_path));
                return;
            }

            // A directory's permissions decide what can be listed, so reconcile.
            if (mask & libc::IN_ATTRIB) != 0
                && is_dir
                && self.tree_roots.iter().any(|r| full_path.starts_with(r))
            {
                // Watch directories that could not be read when they appeared.
                if let Err(err) = self.add_watch_recursive(&full_path, false, out)
                    && matches!(
                        err.raw_os_error(),
                        Some(libc::ENOSPC | libc::EMFILE | libc::ENFILE)
                    )
                {
                    self.fallback_needed = true;
                }
                out.push(RawWatchEvent::Overflow);
            }
        }

        fn forget_watch(&mut self, wd: libc::c_int) {
            if let Some(path) = self.wd_to_path.remove(&wd)
                && self.path_to_wd.get(&path) == Some(&wd)
            {
                self.path_to_wd.remove(&path);
            }
        }

        /// Unmaps the watches of `dir` and everything below it without removing them.
        fn detach_dir_watches(&mut self, dir: &Path) -> Vec<(libc::c_int, PathBuf)> {
            let moved: Vec<(libc::c_int, PathBuf)> = self
                .wd_to_path
                .iter()
                .filter_map(|(&wd, path)| Some((wd, path.strip_prefix(dir).ok()?.to_path_buf())))
                .collect();
            for &(wd, _) in &moved {
                self.forget_watch(wd);
            }
            moved
        }

        fn remove_dir_watches_under(&mut self, dir: &Path) {
            let dead: Vec<(libc::c_int, PathBuf)> = self
                .wd_to_path
                .iter()
                .filter(|(_, p)| p.starts_with(dir))
                .map(|(&wd, p)| (wd, p.clone()))
                .collect();
            for (wd, p) in dead {
                self.wd_to_path.remove(&wd);
                self.path_to_wd.remove(&p);
                unsafe {
                    libc::inotify_rm_watch(self.fd, wd);
                }
            }
        }
    }

    impl RawFileWatcher for InotifyWatcher {
        fn wait_for_events(
            &mut self,
            timeout: Duration,
            cancel: &AtomicBool,
        ) -> Vec<RawWatchEvent> {
            let mut out = Vec::new();
            let deadline = Instant::now() + timeout;

            loop {
                if cancel.load(Ordering::Relaxed) {
                    return out;
                }
                self.drain_nonblocking(&mut out);
                if !out.is_empty() || self.fallback_needed {
                    return out;
                }

                let now = Instant::now();
                if now >= deadline {
                    return out;
                }
                let slice = (deadline - now).min(CANCEL_POLL_SLICE);
                let timeout_ms = slice.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd: self.fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                if rc < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    self.fallback_needed = true;
                    out.push(RawWatchEvent::Overflow);
                    return out;
                }
            }
        }

        fn flush_pending(&mut self) -> Vec<RawWatchEvent> {
            let mut out = Vec::new();
            let pending: Vec<PendingMove> = self.pending_moves.drain().map(|(_, v)| v).collect();
            for moved in pending {
                if moved.is_dir {
                    for (wd, _) in moved.watches {
                        unsafe {
                            libc::inotify_rm_watch(self.fd, wd);
                        }
                    }
                    out.push(RawWatchEvent::Overflow);
                } else {
                    out.push(RawWatchEvent::Deleted(moved.path));
                }
            }
            out
        }

        fn backend_name(&self) -> &'static str {
            "inotify"
        }

        fn needs_polling_fallback(&self) -> bool {
            self.fallback_needed
        }
    }

    impl Drop for InotifyWatcher {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux_inotify::InotifyWatcher;
