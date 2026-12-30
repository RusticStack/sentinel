//! What a power cut can damage. Images and the disks of guests are never synced: a sync waits for the data of everybody
//! on the same file system. A note beside them tells what is new, until the kernel has long written it. After a
//! crash the notes of the boot before say what must not be used any more.

use std::{
    collections::VecDeque,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock, PoisonError},
    thread,
    time::{Duration, Instant},
};

const NOTES: &str = "sentinel-unwritten";

/// The kernel writes what is older than 30 s, and later only while a disk cannot follow. That has an end too: it stops
/// whoever writes before this much is waiting.
const WRITTEN_AFTER: Duration = Duration::from_secs(20 * 60);

fn boot() -> io::Result<&'static str> {
    static BOOT: OnceLock<String> = OnceLock::new();
    if let Some(boot) = BOOT.get() {
        return Ok(boot);
    }
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    Ok(BOOT.get_or_init(|| boot.trim().to_owned()))
}

/// Held while something is written; the note stays for [`WRITTEN_AFTER`] from its end, however that came.
pub(crate) struct Writing(PathBuf);

impl Writing {
    /// Everything was synced, so the note can go at once, and does not come back after a power cut.
    pub(crate) fn written(mut self) -> io::Result<()> {
        let path = std::mem::take(&mut self.0);
        fs::remove_file(&path)?;
        crate::sync_dir(path.parent().expect("a note is in a directory"))
    }
}

impl Drop for Writing {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            forget_later(std::mem::take(&mut self.0));
        }
    }
}

/// Notes `what` in `dir`, before the first byte of what is new there is written.
pub(crate) fn note(dir: &Path, what: &str) -> io::Result<Writing> {
    let notes = dir.join(NOTES);
    crate::private_dir_all(&notes)?;
    let path = notes.join(sentinel_core::AttemptId::new().to_string());
    let mut file = fs::File::create_new(&path)?;
    let note = Writing(path);
    file.write_all(format!("{}\n{what}", boot()?).as_bytes())?;
    file.sync_data()?;
    crate::sync_dir(&notes)?;
    Ok(note)
}

/// Adds `what`, which was synced, to the notes of this boot in `dir`: each lists what was there before it. Those of the
/// boot before stay as they are, because a sync repairs nothing that was damaged.
pub(crate) fn now_written(dir: &Path, what: &str) -> io::Result<()> {
    let boot = boot()?;
    for entry in fs::read_dir(dir.join(NOTES))? {
        let path = entry?.path();
        // The worker removes its notes meanwhile, and one that is still being written lists what is there now.
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if text.split_once('\n').is_none_or(|(noted, _)| noted != boot) {
            continue;
        }
        match fs::File::options().append(true).open(&path) {
            Ok(mut note) => {
                note.write_all(format!(" {what}").as_bytes())?;
                note.sync_data()?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// The notes in `dir` that a crash of the machine left, each with its text. The caller removes one when
/// what it is about is gone.
pub(crate) fn damaged(dir: &Path) -> io::Result<Vec<(PathBuf, String)>> {
    let entries = match fs::read_dir(dir.join(NOTES)) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut damaged = Vec::new();
    for entry in entries {
        let path = entry?.path();
        match fs::read_to_string(&path)?.split_once('\n') {
            Some((noted, _)) if noted == boot()? => forget_later(path),
            Some((_, what)) => damaged.push((path, what.to_owned())),
            // Its writer waits for the whole note before it writes anything else.
            None => fs::remove_file(&path)?,
        }
    }
    Ok(damaged)
}

/// Notes that wait to be removed, oldest first, for one thread that ends with the last of them.
static WAITING: Mutex<VecDeque<(Instant, PathBuf)>> = Mutex::new(VecDeque::new());

fn forget_later(note: PathBuf) {
    let mut waiting = WAITING.lock().unwrap_or_else(PoisonError::into_inner);
    waiting.push_back((Instant::now() + WRITTEN_AFTER, note));
    if waiting.len() > 1 {
        return;
    }
    drop(waiting);
    // Without a thread the notes stay, and a later start forgets them.
    let _ = thread::Builder::new()
        .name("sentinel-written".into())
        .spawn(|| {
            loop {
                let next = WAITING
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .front()
                    .map(|(due, _)| due.saturating_duration_since(Instant::now()));
                match next {
                    None => return,
                    Some(Duration::ZERO) => {}
                    Some(left) => {
                        thread::sleep(left);
                        continue;
                    }
                }
                let mut waiting = WAITING.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some((_, note)) = waiting.pop_front() {
                    let _ = fs::remove_file(note);
                }
                if waiting.is_empty() {
                    return;
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_names_what_is_new_until_it_is_written_and_only_another_boot_reads_it_as_damaged() {
        let dir = tempfile::tempdir().unwrap();
        assert!(damaged(dir.path()).unwrap().is_empty());
        drop(note(dir.path(), "an image").unwrap());
        let notes = dir.path().join(NOTES);
        let path = fs::read_dir(&notes)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert!(
            damaged(dir.path()).unwrap().is_empty(),
            "a restart of the worker damages nothing"
        );
        assert!(path.exists());

        fs::write(&path, "another-boot\nan image").unwrap();
        fs::write(notes.join("torn"), "").unwrap();
        assert_eq!(
            damaged(dir.path()).unwrap(),
            [(path.clone(), "an image".to_owned())]
        );
        assert!(path.exists(), "it stays until what it names is gone");
        assert!(!notes.join("torn").exists());
    }
}
