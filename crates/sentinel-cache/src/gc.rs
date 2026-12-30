use std::{
    collections::{HashMap, HashSet},
    ffi::OsString,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::Mutex,
    time::Duration,
};

use crate::{attach::Attached, lease, manifest, scope};

/// The most a derived storage budget reaches, however large the disk.
pub const MAX_BUDGET_BYTES: u64 = 50 << 30;

pub const DEFAULT_BUDGET_BYTES: u64 = MAX_BUDGET_BYTES;

pub const DEFAULT_PASS_WORK: u64 = 100_000;

pub const IDLE_TTL: Duration = Duration::from_secs(14 * 24 * 60 * 60);

const MAX_CURRENT_BYTES: u64 = 256;

const ENTRY_DEPTH: u32 = 2;

/// Compiler outputs that can each keep one generation of an entry beside the current one. Past that, the one that was
/// not used for longest finds another generation and builds everything once.
pub const MAX_USES: usize = 16;

/// Entries whose shared files are remembered. Past that all of them are counted again.
const MAX_COUNTED: usize = 4096;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GcStats {
    pub entries_seen: u64,
    pub generations_seen: u64,
    pub payload_bytes: u64,
    pub leases_active: u64,
    pub leases_expired: u64,
    pub writing_removed: u64,
    pub generations_removed: u64,
    pub entries_removed: u64,
    pub bytes_freed: u64,
    pub stale_current: u64,
    pub errors: u64,
    pub truncated: bool,
    pub estimated_bytes: u64,
}

impl GcStats {
    pub fn did_work(&self) -> bool {
        self.truncated
            || self.errors > 0
            || self.leases_expired > 0
            || self.writing_removed > 0
            || self.generations_removed > 0
            || self.stale_current > 0
    }
}

#[derive(Clone, Debug, Default)]
pub struct Cursor {
    after: Vec<OsString>,
    cycle_bytes: u64,
    last_total: Option<u64>,
}

struct Candidate {
    path: PathBuf,
    entry: PathBuf,
    name: String,
    used_ms: i64,
    /// What goes with it when the ones used later than it stay.
    bytes: u64,
}

struct Stale {
    entry: PathBuf,
    used_ms: i64,
    bytes: u64,
    generations: u64,
}

pub fn sweep(cache_root: &Path, budget_bytes: u64, max_work: u64) -> GcStats {
    sweep_at(cache_root, budget_bytes, max_work, unix_ms())
}

#[doc(hidden)]
pub fn sweep_at(cache_root: &Path, budget_bytes: u64, max_work: u64, now_ms: i64) -> GcStats {
    resume_at(
        cache_root,
        budget_bytes,
        max_work,
        now_ms,
        &mut Cursor::default(),
    )
}

pub fn resume(cache_root: &Path, budget_bytes: u64, max_work: u64, cursor: &mut Cursor) -> GcStats {
    resume_at(cache_root, budget_bytes, max_work, unix_ms(), cursor)
}

#[doc(hidden)]
pub fn resume_at(
    cache_root: &Path,
    budget_bytes: u64,
    max_work: u64,
    now_ms: i64,
    cursor: &mut Cursor,
) -> GcStats {
    let mut gc = Gc {
        root: cache_root.to_path_buf(),
        stats: GcStats::default(),
        work: 0,
        max_work,
        now_ms,
        evictable: Vec::new(),
        stale: Vec::new(),
        resume: std::mem::take(&mut cursor.after),
        last: Vec::new(),
        path: Vec::new(),
    };
    gc.visit(cache_root, 0);
    cursor.cycle_bytes = cursor.cycle_bytes.saturating_add(gc.stats.payload_bytes);
    if gc.stats.truncated {
        cursor.after = std::mem::take(&mut gc.last);
    } else {
        cursor.last_total = Some(cursor.cycle_bytes);
        cursor.cycle_bytes = 0;
    }
    let estimate = cursor
        .last_total
        .unwrap_or(0)
        .max(cursor.cycle_bytes)
        .max(gc.stats.payload_bytes);
    let freed_before = gc.stats.bytes_freed;
    let mut total = estimate.saturating_sub(freed_before);
    if total > budget_bytes {
        total = gc.enforce_budget(budget_bytes, total);
    }
    let freed = gc.stats.bytes_freed;
    if let Some(last) = &mut cursor.last_total {
        *last = last.saturating_sub(freed);
    }
    cursor.cycle_bytes = cursor.cycle_bytes.saturating_sub(freed);
    gc.stats.estimated_bytes = total;
    gc.stats
}

struct Gc {
    root: PathBuf,
    stats: GcStats,
    work: u64,
    max_work: u64,
    now_ms: i64,
    evictable: Vec<Candidate>,
    stale: Vec<Stale>,
    resume: Vec<OsString>,
    last: Vec<OsString>,
    path: Vec<OsString>,
}

impl Gc {
    fn tick(&mut self) -> bool {
        self.work += 1;
        if self.work > self.max_work {
            self.stats.truncated = true;
            return false;
        }
        true
    }

    fn visit(&mut self, dir: &Path, depth: u32) {
        if self.stats.truncated {
            return;
        }
        if depth == ENTRY_DEPTH {
            self.entry(dir);
            if !self.stats.truncated {
                self.last = self.path.clone();
            }
            return;
        }
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return,
            Err(_) => {
                self.stats.errors += 1;
                return;
            }
        };
        let mut children: Vec<OsString> = Vec::new();
        for child in entries {
            if !self.tick() {
                return;
            }
            match child {
                Ok(child) if child.file_type().is_ok_and(|t| t.is_dir()) => {
                    children.push(child.file_name());
                }
                Ok(_) => {}
                Err(_) => self.stats.errors += 1,
            }
        }
        children.sort_unstable();
        let level = depth as usize;
        for name in children {
            if self.stats.truncated {
                return;
            }
            if let Some(mark) = self.resume.get(level) {
                match name.cmp(mark) {
                    std::cmp::Ordering::Less => continue,
                    std::cmp::Ordering::Equal if level + 1 == self.resume.len() => {
                        self.resume.clear();
                        continue;
                    }
                    std::cmp::Ordering::Equal => {}
                    std::cmp::Ordering::Greater => self.resume.clear(),
                }
            }
            self.path.push(name.clone());
            self.visit(&dir.join(&name), depth + 1);
            self.path.pop();
            if self.resume.len() > level {
                self.resume.clear();
            }
        }
    }

    fn entry(&mut self, entry: &Path) {
        self.stats.entries_seen += 1;
        if !self.tick() {
            return;
        }
        let pins = match lease::pins(entry) {
            Ok(pins) => {
                self.stats.leases_active += pins.leases.active as u64;
                self.stats.leases_expired += pins.leases.expired as u64;
                pins
            }
            Err(_) => {
                self.stats.errors += 1;
                lease::Pins {
                    all: true,
                    ..Default::default()
                }
            }
        };
        if !pins.all && pins.leases.active == 0 {
            self.writing(entry);
        }
        // Before the generations: one that is stored between the two looks would seem to be gone.
        let uses = uses(entry, self.now_ms);
        let (current, used_ms, mut gens) = self.generations(entry);
        for used in &uses {
            if let Some(candidate) = gens.iter_mut().find(|g| g.name == used.generation) {
                candidate.used_ms = candidate.used_ms.max(used.at_ms);
            }
        }
        let there = |used: &Use| gens.iter().any(|g| g.name == used.generation);
        let (wanted, idle): (Vec<_>, Vec<_>) = uses
            .iter()
            .enumerate()
            .partition(|(index, used)| *index < MAX_USES && used.fresh && there(used));
        let keep = |g: &Candidate| Some(&g.name) == current.as_ref();
        let others = gens.iter().filter(|g| !keep(g));
        let spare = others.max_by(|a, b| a.name.cmp(&b.name));
        let spare = spare.map(|g| g.name.clone());
        let spared = |g: &Candidate| {
            Some(&g.name) == spare.as_ref()
                || pins.hold(&g.name)
                || wanted.iter().any(|(_, u)| u.generation == g.name)
        };
        // They go from the last to the first, so a file that several share goes with the first of them.
        gens.sort_by(|a, b| {
            let rank = |g: &Candidate| (!keep(g), !spared(g), -g.used_ms);
            rank(a).cmp(&rank(b)).then_with(|| b.name.cmp(&a.name))
        });
        let shared = self.shared(entry, &gens);
        for (candidate, shared) in gens.iter_mut().zip(shared) {
            candidate.bytes = candidate.bytes.saturating_sub(shared);
        }
        self.stats.generations_seen += gens.len() as u64;
        // Manifest bytes are read from disk: sums saturate rather than wrap or panic on a lying value.
        let seen = gens.iter().fold(0u64, |sum, g| sum.saturating_add(g.bytes));
        self.stats.payload_bytes = self.stats.payload_bytes.saturating_add(seen);
        if pins.all {
            return;
        }
        // A young empty shell may be a pin or a writer between making the entry directory and its marker;
        // removing it would answer that holder NotFound.
        if used_ms.is_none() && gens.is_empty() {
            if self.young(entry) {
                return;
            }
            self.remove_entry(Stale {
                entry: entry.to_path_buf(),
                used_ms: 0,
                bytes: 0,
                generations: 0,
            });
            return;
        }
        if let Some(used_ms) = used_ms
            && used_ms.saturating_add(IDLE_TTL.as_millis() as i64) <= self.now_ms
        {
            let generations = gens.len() as u64;
            self.remove_entry(Stale {
                entry: entry.to_path_buf(),
                used_ms,
                bytes: seen,
                generations,
            });
            return;
        }
        for (_, used) in idle {
            used.forget(entry);
        }
        let mut kept_bytes = 0u64;
        let mut kept = 0u64;
        for cand in gens {
            if self.stats.truncated {
                return;
            }
            if keep(&cand) {
                kept_bytes = kept_bytes.saturating_add(cand.bytes);
                kept += 1;
                continue;
            }
            if spared(&cand) {
                kept_bytes = kept_bytes.saturating_add(cand.bytes);
                kept += 1;
                self.evictable.push(cand);
                continue;
            }
            self.remove_gen(cand);
        }
        if let Some(used_ms) = used_ms {
            self.stale.push(Stale {
                entry: entry.to_path_buf(),
                used_ms,
                bytes: kept_bytes,
                generations: kept,
            });
        }
    }

    /// How much of each generation is in one that stands before it: they are hard links to one file.
    fn shared(&mut self, entry: &Path, gens: &[Candidate]) -> Vec<u64> {
        /// A generation never changes, so its files are only looked at again when the entry has others or another
        /// order. Copies with another time come and go without that, and count whole until then.
        static COUNTED: Mutex<Option<Counted>> = Mutex::new(None);
        type Counted = HashMap<PathBuf, (Vec<String>, Vec<u64>)>;

        if gens.len() < 2 {
            return vec![0; gens.len()];
        }
        let names: Vec<String> = gens.iter().map(|g| g.name.clone()).collect();
        {
            let counted = COUNTED.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((of, shared)) = counted.as_ref().and_then(|c| c.get(entry))
                && *of == names
            {
                return shared.clone();
            }
        }
        let mut seen = HashSet::new();
        let mut files = 0;
        let count = |g: &Candidate| shared_with(&g.path, &mut seen, &mut files);
        let shared: Vec<u64> = gens.iter().map(count).collect();
        self.work += files / FILES_PER_WORK;
        let mut counted = COUNTED.lock().unwrap_or_else(|p| p.into_inner());
        let counted = counted.get_or_insert_default();
        if counted.len() >= MAX_COUNTED {
            counted.clear();
        }
        counted.insert(entry.to_owned(), (names, shared.clone()));
        shared
    }

    fn fresh(&self, meta: &fs::Metadata) -> bool {
        !meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .is_some_and(|d| {
                d.as_millis() as i64 + lease::MAX_TTL.as_millis() as i64 <= self.now_ms
            })
    }

    fn young(&self, dir: &Path) -> bool {
        fs::symlink_metadata(dir).is_ok_and(|meta| self.fresh(&meta))
    }

    fn writing(&mut self, entry: &Path) {
        let dir = entry.join(scope::WRITING_NAME);
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            return;
        };
        if !meta.is_dir() || !self.tick() {
            return;
        }
        if lease::writing_lock_live(entry) {
            return;
        }
        if self.fresh(&meta) {
            return;
        }
        if !self.tick() {
            return;
        }
        match fs::remove_dir_all(&dir) {
            Ok(()) => self.stats.writing_removed += 1,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => self.stats.errors += 1,
        }
    }

    fn generations(&mut self, entry: &Path) -> (Option<String>, Option<i64>, Vec<Candidate>) {
        let mut gens = Vec::new();
        let entries = match fs::read_dir(entry) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => return (None, None, gens),
            Err(_) => {
                self.stats.errors += 1;
                return (None, None, gens);
            }
        };
        for child in entries {
            if self.stats.truncated {
                return (None, None, Vec::new());
            }
            if !self.tick() {
                return (None, None, Vec::new());
            }
            let Ok(child) = child else {
                self.stats.errors += 1;
                continue;
            };
            let name = child.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with(scope::GONE_PREFIX) {
                let _ = fs::remove_dir_all(child.path());
                continue;
            }
            if !name.starts_with("gen-") || !child.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let bytes = match manifest::read(&child.path()) {
                crate::outcome::Outcome::Hit(hit) => {
                    let copies = crate::settled::count_dated(&child.path()) as u64;
                    hit.bytes.saturating_mul(copies + 1)
                }
                _ => 0,
            };
            gens.push(Candidate {
                path: child.path(),
                entry: entry.to_path_buf(),
                name: name.to_owned(),
                used_ms: generation_ms(name).unwrap_or(0),
                bytes,
            });
        }
        let pointer = fs::symlink_metadata(entry.join(scope::CURRENT_NAME))
            .ok()
            .filter(|m| m.is_file());
        // Without a pointer (a crash between a first publish's rename and its pointer swap) the entry ages by
        // its newest generation, so idleness and the budget reach it like any other entry.
        let used_ms = pointer
            .as_ref()
            .and_then(modified_ms)
            .or_else(|| newest_generation_ms(&gens));
        let current = read_current(entry);
        let usable = current
            .as_ref()
            .is_some_and(|name| gens.iter().any(|g| &g.name == name));
        if pointer.is_some() && !usable {
            self.stats.stale_current += 1;
        }
        (current, used_ms, gens)
    }

    fn remove_gen(&mut self, cand: Candidate) {
        if !self.tick() {
            return;
        }
        // A job that came since the look at the leases may have chosen it.
        let gone = (cand.entry).join(format!("{}{}", scope::GONE_PREFIX, cand.name));
        let removed = match lease::set_generation_aside(&cand.entry, &cand.name, &gone) {
            Ok(false) => return,
            Ok(true) => fs::remove_dir_all(&gone),
            Err(e) => Err(e),
        };
        match removed {
            Ok(()) => {
                self.stats.generations_removed += 1;
                self.stats.bytes_freed = self.stats.bytes_freed.saturating_add(cand.bytes);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => self.stats.errors += 1,
        }
    }

    fn removable(&mut self, entry: &Path) -> bool {
        let pinned = match lease::sweep(entry) {
            Ok(found) => {
                self.stats.leases_expired += found.expired as u64;
                found.active > 0
            }
            Err(_) => true,
        };
        !pinned && !lease::writing_lock_live(entry)
    }

    fn remove_entry(&mut self, stale: Stale) -> bool {
        if !self.tick() || !self.removable(&stale.entry) {
            return false;
        }
        // A pin taken before the rename holds it off, and one taken after lands in a fresh entry directory that this
        // removal never touches. A writer without a pin is only seen afterwards: then the entry goes back.
        let Some(name) = stale.entry.file_name().and_then(|n| n.to_str()) else {
            return false;
        };
        let aside = stale
            .entry
            .with_file_name(format!("{name}.gc-{:08x}", lease::rand_u32()));
        match lease::set_aside(&stale.entry, 0, &stale.entry, &aside) {
            Ok(true) => {}
            Ok(false) => return false,
            Err(e) if e.kind() == ErrorKind::NotFound => return false,
            Err(_) => {
                self.stats.errors += 1;
                return false;
            }
        }
        if !self.removable(&aside) {
            let _ = fs::rename(&aside, &stale.entry);
            return false;
        }
        match fs::remove_dir_all(&aside) {
            Ok(()) => {
                self.stats.entries_removed += 1;
                self.stats.generations_removed += stale.generations;
                self.stats.bytes_freed = self.stats.bytes_freed.saturating_add(stale.bytes);
                let mut dir = stale.entry.parent();
                while let Some(d) = dir {
                    if d == self.root || fs::remove_dir(d).is_err() {
                        break;
                    }
                    dir = d.parent();
                }
                true
            }
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(_) => {
                self.stats.errors += 1;
                false
            }
        }
    }

    fn enforce_budget(&mut self, budget_bytes: u64, mut total: u64) -> u64 {
        let walked_out = std::mem::replace(&mut self.stats.truncated, false);
        self.max_work = self.work.saturating_add(self.max_work);
        self.evictable
            .sort_by(|a, b| (a.used_ms, &a.name).cmp(&(b.used_ms, &b.name)));
        let evictable = std::mem::take(&mut self.evictable);
        for cand in evictable {
            if total <= budget_bytes || self.stats.truncated {
                break;
            }
            let entry = cand.entry.clone();
            // All that it has is in others that stay.
            if cand.bytes == 0 || lease::writing_lock_live(&entry) {
                continue;
            }
            let bytes = cand.bytes;
            let before = self.stats.generations_removed;
            self.remove_gen(cand);
            if self.stats.generations_removed > before {
                total = total.saturating_sub(bytes);
                if let Some(s) = self.stale.iter_mut().find(|s| s.entry == entry) {
                    s.bytes = s.bytes.saturating_sub(bytes);
                    s.generations = s.generations.saturating_sub(1);
                }
            }
        }
        self.stale.sort_by_key(|s| s.used_ms);
        let stale = std::mem::take(&mut self.stale);
        for entry in stale {
            if total <= budget_bytes || self.stats.truncated {
                break;
            }
            let bytes = entry.bytes;
            if self.remove_entry(entry) {
                total = total.saturating_sub(bytes);
            }
        }
        self.stats.truncated |= walked_out;
        total
    }
}

fn modified_ms(meta: &fs::Metadata) -> Option<i64> {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as i64)
}

/// The time embedded in a `gen-<unix_ms>-<rand>` name; no syscall, and it survives a copy that resets mtimes.
fn generation_ms(name: &str) -> Option<i64> {
    let (ms, _) = name.strip_prefix("gen-")?.split_once('-')?;
    ms.parse().ok()
}

/// A name that does not parse falls back to its directory's mtime.
fn newest_generation_ms(gens: &[Candidate]) -> Option<i64> {
    gens.iter()
        .filter_map(|g| {
            generation_ms(&g.name).or_else(|| {
                fs::symlink_metadata(&g.path)
                    .ok()
                    .and_then(|m| modified_ms(&m))
            })
        })
        .max()
}

fn read_current(entry: &Path) -> Option<String> {
    let path = entry.join(scope::CURRENT_NAME);
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_CURRENT_BYTES {
        return None;
    }
    let text = fs::read_to_string(&path).ok()?;
    let name = text.trim();
    if name.starts_with("gen-") && !name.contains(['/', '\\']) && !name.contains("..") {
        Some(name.to_owned())
    } else {
        None
    }
}

/// One look at a file is much less than one unit of a pass's work, which can read a manifest.
const FILES_PER_WORK: u64 = 32;

/// The bytes of a generation's files that are in `seen` already. Adds the others.
fn shared_with(generation: &Path, seen: &mut HashSet<u64>, files: &mut u64) -> u64 {
    cfg_select! {
        unix => {
            use std::os::unix::fs::MetadataExt;
            let mut dirs = vec![generation.to_owned()];
            let mut shared = 0u64;
            while let Some(dir) = dirs.pop() {
                for child in fs::read_dir(dir).into_iter().flatten().flatten() {
                    let Ok(meta) = child.metadata() else { continue };
                    *files += 1;
                    if meta.is_dir() {
                        dirs.push(child.path());
                    } else if meta.nlink() > 1 && !seen.insert(meta.ino()) {
                        shared = shared.saturating_add(meta.len());
                    }
                }
            }
            shared
        }
        _ => {
            let _ = (generation, seen, files);
            0
        }
    }
}

struct Use {
    file: PathBuf,
    generation: String,
    at_ms: i64,
    fresh: bool,
}

impl Use {
    /// Unless a job has written it again since it was read, or is about to.
    fn forget(&self, entry: &Path) {
        let same = fs::read_to_string(&self.file).unwrap_or_default() == self.generation
            && fs::metadata(&self.file).ok().as_ref().and_then(modified_ms) == Some(self.at_ms);
        if same && lease::pins(entry).is_ok_and(|pins| !pins.all) {
            let _ = fs::remove_file(&self.file);
        }
    }
}

/// The latest first.
fn uses(entry: &Path, now_ms: i64) -> Vec<Use> {
    let children = fs::read_dir(entry.join(scope::USES_NAME)).into_iter();
    let mut uses: Vec<Use> = children
        .flatten()
        .flatten()
        .map(|child| {
            let at_ms = child.metadata().ok().as_ref().and_then(modified_ms);
            let at_ms = at_ms.unwrap_or(0);
            Use {
                generation: fs::read_to_string(child.path()).unwrap_or_default(),
                file: child.path(),
                at_ms,
                fresh: at_ms.saturating_add(IDLE_TTL.as_millis() as i64) > now_ms,
            }
        })
        .collect();
    uses.sort_by_key(|used| std::cmp::Reverse(used.at_ms));
    uses
}

/// Keeps `generation` of `used` for as long as `output`, which was built beside it, is used. One output keeps one
/// generation, so a job that runs often takes nothing from one that runs seldom.
pub fn note_use(
    cache_root: &Path,
    output: &Attached,
    used: &Attached,
    generation: &str,
) -> std::io::Result<()> {
    let entry = used.entry_dir(cache_root);
    let _pin =
        lease::Lease::acquire(&entry, "use", lease::DEFAULT_TTL).map_err(std::io::Error::other)?;
    let output = output.entry_dir(cache_root);
    let name = output.strip_prefix(cache_root).unwrap_or(&output);
    let name = blake3::hash(name.as_os_str().as_encoded_bytes());
    let uses = entry.join(scope::USES_NAME);
    fs::create_dir_all(&uses)?;
    fs::write(uses.join(name.to_hex().as_str()), generation)
}

pub(crate) fn touch(entry: &Path) {
    if let Ok(file) = fs::OpenOptions::new()
        .write(true)
        .open(entry.join(scope::CURRENT_NAME))
    {
        let _ = file.set_modified(std::time::SystemTime::now());
    }
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generation_that_a_job_chose_after_the_look_at_the_leases_stays() {
        let temp = tempfile::tempdir().unwrap();
        let entry = temp.path().join("scope").join("entry");
        let generation = |name: &str| {
            fs::create_dir_all(entry.join(name)).unwrap();
            Candidate {
                path: entry.join(name),
                entry: entry.clone(),
                name: name.to_owned(),
                used_ms: 0,
                bytes: 1,
            }
        };
        let mut gc = Gc {
            root: temp.path().to_owned(),
            stats: GcStats::default(),
            work: 0,
            max_work: 100,
            now_ms: 0,
            evictable: Vec::new(),
            stale: Vec::new(),
            resume: Vec::new(),
            last: Vec::new(),
            path: Vec::new(),
        };
        let (own, other) = ("gen-1-00000001", "gen-2-00000002");
        let (first, second) = (generation(own), generation(other));

        let job = lease::Lease::acquire(&entry, "attempt-1", lease::DEFAULT_TTL).unwrap();
        gc.remove_gen(second);
        assert!(entry.join(other).exists(), "the job may still choose it");
        job.hold_only(Some(own));
        gc.remove_gen(first);
        assert!(entry.join(own).exists(), "the job reads it");
        assert_eq!(gc.stats, GcStats::default());
        gc.remove_gen(generation(other));
        assert!(!entry.join(other).exists());
        assert_eq!((gc.stats.generations_removed, gc.stats.bytes_freed), (1, 1));
        drop(job);
        gc.remove_gen(generation(own));
        assert_eq!(gc.stats.generations_removed, 2);

        fs::create_dir(entry.join("gone-gen-3-00000003")).unwrap();
        gc.generations(&entry);
        assert_eq!(fs::read_dir(&entry).unwrap().count(), 1, "only its leases");
    }

    #[test]
    fn a_use_that_was_noted_again_since_the_look_is_not_forgotten() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join(scope::USES_NAME);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("output"), "gen-1-00000001").unwrap();
        let old = uses(temp.path(), 0).remove(0);
        fs::write(dir.join("output"), "gen-2-00000002").unwrap();
        old.forget(temp.path());
        let new = uses(temp.path(), 0).remove(0);
        assert_eq!(new.generation, "gen-2-00000002");

        let pin = lease::Lease::acquire(temp.path(), "use", lease::DEFAULT_TTL).unwrap();
        new.forget(temp.path());
        assert!(new.file.exists(), "somebody may be writing it");
        drop(pin);
        new.forget(temp.path());
        assert!(!new.file.exists());
    }
}
