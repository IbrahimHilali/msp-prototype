//! In-memory SQLite VFS that records every write, truncate, sync and delete,
//! so a run can be replayed up to any point and "power-cut" there.
//!
//! Durability model (what a POSIX file system plus SQLite's own assumptions
//! guarantee, and nothing more):
//!
//! * A write or truncate is durable only after a later `xSync` of the same file.
//!   Unsynced writes to one file may survive in any subset and any order, and
//!   each one may be torn at 512-byte sector granularity.
//! * Creating or deleting a file is a directory operation. It is durable once
//!   the file is synced (SQLite's unix VFS fsyncs the directory on a new
//!   journal's first sync) or, for a delete, when SQLite asks for `syncDir`.
//!   Unsynced directory operations survive as an in-order prefix, as with a
//!   journaling file system's ordered metadata.
//!
//! Files live under `/<volume>/...`. Each volume has its own event log, so
//! independent tests can share the process. Locking is a no-op: use one
//! connection per volume at a time.
use rusqlite::ffi;
use std::collections::{BTreeMap, HashMap};
use std::ffi::{c_char, c_int, c_void, CStr};
use std::sync::{Mutex, Once};

pub const VFS_NAME: &str = "mpccsim";
const SECTOR: usize = 512;

#[derive(Clone, Debug)]
pub enum Event {
    Create(String),
    Write(String, u64, Vec<u8>),
    Truncate(String, u64),
    Sync(String),
    Delete(String, bool),
    /// Workload marker: operation `n` returned to its caller.
    Mark(usize),
}

#[derive(Default)]
struct Volume {
    files: HashMap<String, Vec<u8>>,
    log: Vec<Event>,
}

static FS: Mutex<BTreeMap<String, Volume>> = Mutex::new(BTreeMap::new());
static TEMP_COUNTER: Mutex<u64> = Mutex::new(0);

fn fs() -> std::sync::MutexGuard<'static, BTreeMap<String, Volume>> {
    FS.lock().unwrap_or_else(|e| e.into_inner())
}

fn volume_of(path: &str) -> String {
    path.trim_start_matches('/').split('/').next().unwrap_or("").to_owned()
}

/// URI that opens `path` (e.g. `/vol/ledger.db`) through this VFS.
pub fn uri(path: &str) -> String {
    format!("file:{path}?vfs={VFS_NAME}")
}

/// Forget a volume entirely.
pub fn reset(volume: &str) {
    fs().remove(volume);
}

pub fn mark(volume: &str, n: usize) {
    fs().entry(volume.to_owned()).or_default().log.push(Event::Mark(n));
}

pub fn log(volume: &str) -> Vec<Event> {
    fs().get(volume).map(|v| v.log.clone()).unwrap_or_default()
}

/// Current (volatile) contents of every file in a volume.
pub fn files(volume: &str) -> BTreeMap<String, Vec<u8>> {
    fs().get(volume).map(|v| v.files.iter().map(|(k, d)| (k.clone(), d.clone())).collect())
        .unwrap_or_default()
}

/// Install `files` (keyed by full path inside `volume`) as a fresh volume.
pub fn install(volume: &str, files: BTreeMap<String, Vec<u8>>) {
    let mut fs = fs();
    fs.insert(volume.to_owned(), Volume { files: files.into_iter().collect(), log: Vec::new() });
}

/// Rewrite paths from one volume to another (`/a/x` -> `/b/x`).
pub fn rebase(files: BTreeMap<String, Vec<u8>>, from: &str, to: &str) -> BTreeMap<String, Vec<u8>> {
    let prefix = format!("/{from}/");
    files.into_iter().map(|(k, v)| {
        let rest = k.strip_prefix(&prefix).unwrap_or(&k).to_owned();
        (format!("/{to}/{rest}"), v)
    }).collect()
}

// ---------------------------------------------------------------------------
// Crash reconstruction
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Pending { Create, Write(u64, Vec<u8>), Truncate(u64), Delete }

#[derive(Default, Clone)]
struct FileState { durable: Option<Vec<u8>>, pending: Vec<Pending> }

fn write_at(data: &mut Vec<u8>, offset: u64, bytes: &[u8]) {
    let offset = offset as usize;
    if data.len() < offset + bytes.len() { data.resize(offset + bytes.len(), 0); }
    data[offset..offset + bytes.len()].copy_from_slice(bytes);
}

fn apply_all(mut state: Option<Vec<u8>>, ops: &[Pending]) -> Option<Vec<u8>> {
    for op in ops {
        match op {
            Pending::Create => { if state.is_none() { state = Some(Vec::new()); } }
            Pending::Delete => state = None,
            Pending::Write(off, bytes) => if let Some(d) = state.as_mut() { write_at(d, *off, bytes) },
            Pending::Truncate(n) => if let Some(d) = state.as_mut() { d.resize(*n as usize, 0) },
        }
    }
    state
}

/// Decisions for one simulated power cut. `next()` returns arbitrary bytes.
pub trait Chooser { fn next(&mut self) -> u8; }

/// Everything lost: only synced state survives.
pub struct Nothing;
impl Chooser for Nothing { fn next(&mut self) -> u8 { 0 } }
/// Everything that reached the OS survives (a process crash, not a power cut).
pub struct Everything;
impl Chooser for Everything { fn next(&mut self) -> u8 { 255 } }

/// Disk image after a power cut just before log event `cut` (exclusive).
pub fn crash_image(log: &[Event], cut: usize, chooser: &mut dyn Chooser) -> BTreeMap<String, Vec<u8>> {
    let mut files: BTreeMap<String, FileState> = BTreeMap::new();
    for event in &log[..cut] {
        match event {
            Event::Create(p) => files.entry(p.clone()).or_default().pending.push(Pending::Create),
            Event::Write(p, off, bytes) =>
                files.entry(p.clone()).or_default().pending.push(Pending::Write(*off, bytes.clone())),
            Event::Truncate(p, n) => files.entry(p.clone()).or_default().pending.push(Pending::Truncate(*n)),
            Event::Delete(p, true) => {
                let f = files.entry(p.clone()).or_default();
                f.durable = None;
                f.pending.clear();
            }
            Event::Delete(p, false) => files.entry(p.clone()).or_default().pending.push(Pending::Delete),
            Event::Sync(p) => {
                let f = files.entry(p.clone()).or_default();
                f.durable = apply_all(f.durable.take(), &f.pending);
                f.pending.clear();
            }
            Event::Mark(_) => {}
        }
    }
    let mut image = BTreeMap::new();
    for (path, f) in files {
        let mut state = f.durable;
        // Directory operations survive as an in-order prefix.
        let meta_ops = f.pending.iter().filter(|o| matches!(o, Pending::Create | Pending::Delete)).count();
        let mut meta_budget = if meta_ops == 0 { 0 } else { chooser.next() as usize % (meta_ops + 1) };
        let mut live = true; // data writes reach the current incarnation of the file
        for op in &f.pending {
            match op {
                Pending::Create | Pending::Delete if meta_budget == 0 => live = false,
                Pending::Create => {
                    meta_budget -= 1;
                    if state.is_none() { state = Some(Vec::new()); }
                    live = true;
                }
                Pending::Delete => { meta_budget -= 1; state = None; }
                Pending::Truncate(n) => if live && chooser.next() & 1 == 1 {
                    if let Some(d) = state.as_mut() { d.resize(*n as usize, 0); }
                },
                Pending::Write(off, bytes) => if live {
                    let Some(d) = state.as_mut() else { continue };
                    match chooser.next() % 4 {
                        0 => {}                               // lost
                        1 => {                                // torn at sector granularity
                            let mut start = 0usize;
                            while start < bytes.len() {
                                let abs = *off as usize + start;
                                let end = (start + SECTOR - abs % SECTOR).min(bytes.len());
                                if chooser.next() & 1 == 1 { write_at(d, abs as u64, &bytes[start..end]); }
                                start = end;
                            }
                        }
                        _ => write_at(d, *off, bytes),        // fully persisted
                    }
                },
            }
        }
        if let Some(data) = state { image.insert(path, data); }
    }
    image
}

// ---------------------------------------------------------------------------
// VFS implementation
// ---------------------------------------------------------------------------

#[repr(C)]
struct SimFile {
    base: ffi::sqlite3_file,
    path: *mut String,
    delete_on_close: bool,
}

unsafe fn path_of<'a>(file: *mut ffi::sqlite3_file) -> &'a str {
    &*(*(file as *mut SimFile)).path
}

fn record(path: &str, event: Event) {
    let vol = volume_of(path);
    if vol != "__temp" { fs().entry(vol).or_default().log.push(event); }
}

fn with_file<T>(path: &str, f: impl FnOnce(&mut Vec<u8>) -> T) -> Option<T> {
    let mut fs = fs();
    fs.get_mut(&volume_of(path)).and_then(|v| v.files.get_mut(path)).map(f)
}

unsafe extern "C" fn x_close(file: *mut ffi::sqlite3_file) -> c_int {
    let sim = file as *mut SimFile;
    let path = Box::from_raw((*sim).path);
    if (*sim).delete_on_close {
        if let Some(v) = fs().get_mut(&volume_of(&path)) { v.files.remove(path.as_str()); }
    }
    (*sim).base.pMethods = std::ptr::null();
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_read(file: *mut ffi::sqlite3_file, buf: *mut c_void, amt: c_int, off: i64) -> c_int {
    let out = std::slice::from_raw_parts_mut(buf as *mut u8, amt as usize);
    let off = off as usize;
    let got = with_file(path_of(file), |d| {
        let n = d.len().saturating_sub(off).min(out.len());
        if n > 0 { out[..n].copy_from_slice(&d[off..off + n]); }
        n
    }).unwrap_or(0);
    if got < out.len() {
        out[got..].fill(0);
        return ffi::SQLITE_IOERR_SHORT_READ;
    }
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_write(file: *mut ffi::sqlite3_file, buf: *const c_void, amt: c_int, off: i64) -> c_int {
    let bytes = std::slice::from_raw_parts(buf as *const u8, amt as usize).to_vec();
    let path = path_of(file).to_owned();
    if with_file(&path, |d| write_at(d, off as u64, &bytes)).is_none() { return ffi::SQLITE_IOERR_WRITE; }
    record(&path, Event::Write(path.clone(), off as u64, bytes));
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_truncate(file: *mut ffi::sqlite3_file, size: i64) -> c_int {
    let path = path_of(file).to_owned();
    if with_file(&path, |d| d.resize(size as usize, 0)).is_none() { return ffi::SQLITE_IOERR_TRUNCATE; }
    record(&path, Event::Truncate(path.clone(), size as u64));
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_sync(file: *mut ffi::sqlite3_file, _flags: c_int) -> c_int {
    let path = path_of(file).to_owned();
    record(&path, Event::Sync(path.clone()));
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_file_size(file: *mut ffi::sqlite3_file, size: *mut i64) -> c_int {
    *size = with_file(path_of(file), |d| d.len() as i64).unwrap_or(0);
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_lock(_: *mut ffi::sqlite3_file, _: c_int) -> c_int { ffi::SQLITE_OK }
unsafe extern "C" fn x_check_reserved(_: *mut ffi::sqlite3_file, out: *mut c_int) -> c_int {
    *out = 0;
    ffi::SQLITE_OK
}
unsafe extern "C" fn x_file_control(_: *mut ffi::sqlite3_file, _: c_int, _: *mut c_void) -> c_int {
    ffi::SQLITE_NOTFOUND
}
unsafe extern "C" fn x_sector_size(_: *mut ffi::sqlite3_file) -> c_int { SECTOR as c_int }
unsafe extern "C" fn x_device_characteristics(_: *mut ffi::sqlite3_file) -> c_int { 0 }

static IO_METHODS: ffi::sqlite3_io_methods = ffi::sqlite3_io_methods {
    iVersion: 1,
    xClose: Some(x_close),
    xRead: Some(x_read),
    xWrite: Some(x_write),
    xTruncate: Some(x_truncate),
    xSync: Some(x_sync),
    xFileSize: Some(x_file_size),
    xLock: Some(x_lock),
    xUnlock: Some(x_lock),
    xCheckReservedLock: Some(x_check_reserved),
    xFileControl: Some(x_file_control),
    xSectorSize: Some(x_sector_size),
    xDeviceCharacteristics: Some(x_device_characteristics),
    xShmMap: None,
    xShmLock: None,
    xShmBarrier: None,
    xShmUnmap: None,
    xFetch: None,
    xUnfetch: None,
};

unsafe extern "C" fn x_open(_vfs: *mut ffi::sqlite3_vfs, name: *const c_char, file: *mut ffi::sqlite3_file,
                            flags: c_int, out_flags: *mut c_int) -> c_int {
    let sim = file as *mut SimFile;
    (*sim).base.pMethods = std::ptr::null();
    let path = if name.is_null() {
        let mut counter = TEMP_COUNTER.lock().unwrap_or_else(|e| e.into_inner());
        *counter += 1;
        format!("/__temp/{}", *counter)
    } else {
        match CStr::from_ptr(name).to_str() { Ok(p) => p.to_owned(), Err(_) => return ffi::SQLITE_CANTOPEN }
    };
    {
        let mut fs = fs();
        let vol = fs.entry(volume_of(&path)).or_default();
        if !vol.files.contains_key(&path) {
            if flags & ffi::SQLITE_OPEN_CREATE == 0 { return ffi::SQLITE_CANTOPEN; }
            vol.files.insert(path.clone(), Vec::new());
            drop(fs);
            record(&path, Event::Create(path.clone()));
        }
    }
    (*sim).path = Box::into_raw(Box::new(path));
    (*sim).delete_on_close = name.is_null() || flags & ffi::SQLITE_OPEN_DELETEONCLOSE != 0;
    (*sim).base.pMethods = &IO_METHODS;
    if !out_flags.is_null() { *out_flags = flags; }
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_delete(_vfs: *mut ffi::sqlite3_vfs, name: *const c_char, sync_dir: c_int) -> c_int {
    let Ok(path) = CStr::from_ptr(name).to_str() else { return ffi::SQLITE_IOERR_DELETE };
    let removed = fs().get_mut(&volume_of(path)).and_then(|v| v.files.remove(path)).is_some();
    if !removed { return ffi::SQLITE_IOERR_DELETE_NOENT; }
    record(path, Event::Delete(path.to_owned(), sync_dir != 0));
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_access(_vfs: *mut ffi::sqlite3_vfs, name: *const c_char, _flags: c_int,
                              out: *mut c_int) -> c_int {
    let Ok(path) = CStr::from_ptr(name).to_str() else { *out = 0; return ffi::SQLITE_OK };
    // Like the unix VFS: an empty file does not "exist" for hot-journal detection.
    *out = with_file(path, |d| !d.is_empty()).unwrap_or(false) as c_int;
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_full_pathname(_vfs: *mut ffi::sqlite3_vfs, name: *const c_char, n_out: c_int,
                                     out: *mut c_char) -> c_int {
    let bytes = CStr::from_ptr(name).to_bytes_with_nul();
    if bytes.len() > n_out as usize { return ffi::SQLITE_CANTOPEN; }
    std::ptr::copy_nonoverlapping(bytes.as_ptr() as *const c_char, out, bytes.len());
    ffi::SQLITE_OK
}

unsafe extern "C" fn x_randomness(_vfs: *mut ffi::sqlite3_vfs, n: c_int, out: *mut c_char) -> c_int {
    // Deterministic: runs must replay identically.
    std::ptr::write_bytes(out, 0, n as usize);
    n
}
unsafe extern "C" fn x_sleep(_vfs: *mut ffi::sqlite3_vfs, us: c_int) -> c_int { us }
unsafe extern "C" fn x_current_time(_vfs: *mut ffi::sqlite3_vfs, out: *mut f64) -> c_int {
    *out = 2_461_000.5; // fixed Julian day; SQLite time functions are unused by the ledger
    ffi::SQLITE_OK
}
unsafe extern "C" fn x_last_error(_vfs: *mut ffi::sqlite3_vfs, _: c_int, _: *mut c_char) -> c_int { 0 }

/// Register the VFS once per process (not as the default VFS).
pub fn register() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| unsafe {
        let vfs = Box::new(ffi::sqlite3_vfs {
            iVersion: 1,
            szOsFile: std::mem::size_of::<SimFile>() as c_int,
            mxPathname: 512,
            pNext: std::ptr::null_mut(),
            zName: c"mpccsim".as_ptr(),
            pAppData: std::ptr::null_mut(),
            xOpen: Some(x_open),
            xDelete: Some(x_delete),
            xAccess: Some(x_access),
            xFullPathname: Some(x_full_pathname),
            xDlOpen: None,
            xDlError: None,
            xDlSym: None,
            xDlClose: None,
            xRandomness: Some(x_randomness),
            xSleep: Some(x_sleep),
            xCurrentTime: Some(x_current_time),
            xGetLastError: Some(x_last_error),
            xCurrentTimeInt64: None,
            xSetSystemCall: None,
            xGetSystemCall: None,
            xNextSystemCall: None,
        });
        let rc = ffi::sqlite3_vfs_register(Box::leak(vfs), 0);
        assert_eq!(rc, ffi::SQLITE_OK, "register simulated VFS");
    });
}
