//! The copy of an image that Microsoft may have activated. It is moved here before Microsoft is asked, and what the asking
//! machine writes has a second name here before the question. So nothing that goes wrong afterwards, the end of this worker
//! included, takes an activation away that is paid for: whoever comes next goes on from here, without Microsoft.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use sentinel_core::AttemptId;

use super::{DISK, Image, Licence, build, dir, licence::wipe};
use crate::{
    Error, Result,
    microvm::{qcow2::Overlay, remove_named, vm_dir},
    sync_dir,
};

/// Beside the images, which have names without a dot in front.
const PAID: &str = ".paid";
/// The record of the image it was made from, as it was.
const FROM: &str = "from.json";
/// The machine that asks Microsoft. While this is missing nobody has.
const ASKED: &str = "asked";
/// Why Microsoft refused. Missing when it did not, and when nobody heard the answer.
const REFUSED: &str = "refused";
/// What a machine wrote over the disk and is not in it yet.
const WROTE: &str = "wrote";

pub(super) struct Paid {
    path: PathBuf,
    /// As it was before.
    pub(super) image: Image,
}

/// Takes the leftovers of one that has become the image away.
pub(super) fn tidy(root: &Path) -> Result<()> {
    let path = dir(root).join(PAID);
    build::settle(root, &path)?;
    if path.exists() && !path.join(DISK).exists() {
        fs::remove_dir_all(&path)?;
    }
    Ok(())
}

fn open(root: &Path) -> Result<Option<Paid>> {
    let path = dir(root).join(PAID);
    let text = match fs::read(path.join(FROM)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        text => text?,
    };
    let image = Image::recorded(root, &text)
        .ok_or_else(|| Error::Preparation("the record of the kept copy cannot be read".into()))?;
    Ok(Some(Paid { path, image }))
}

/// Gives the kept copy up, for a person who says so. Whether there was one.
pub(super) fn discard(root: &Path) -> Result<bool> {
    let _lock = build::lock(root)?;
    tidy(root)?;
    let Some(paid) = open(root)? else {
        return Ok(false);
    };
    if let Ok(mut now) = Image::open(root, &paid.image.name)
        && now.id == paid.image.id
        && now.licence.is_kept()
    {
        now.licence = Licence::Refused {
            reason: "its copy that Microsoft may have activated was given up on this worker".into(),
        };
        now.publish(root)?;
    }
    fs::remove_dir_all(&paid.path)?;
    Ok(true)
}

impl Paid {
    /// The copy that was made from `image`, if there is one.
    pub(super) fn of(root: &Path, image: &Image) -> Result<Option<Self>> {
        let Some(paid) = open(root)? else {
            return Ok(None);
        };
        if paid.image.id != image.id {
            return Err(Error::Preparation(format!(
                "a copy of Windows image {} that Microsoft may have activated is kept, and that image was replaced. `sentinel-worker windows-image --discard-activation` gives the copy up",
                paid.image.name
            )));
        }
        if image.licence.is_kept() {
            return Ok(Some(paid));
        }
        // The image got its verdict, and only the end of it was cut off.
        fs::remove_dir_all(&paid.path)?;
        Ok(None)
    }

    /// Keeps the converted copy in `work`. The image takes no jobs from here on: whoever finds it asks for this copy.
    pub(super) fn keep(root: &Path, work: &Path, image: &Image) -> Result<Self> {
        let paid = Self {
            path: dir(root).join(PAID),
            image: image.clone(),
        };
        let staged = work.join("paid");
        fs::create_dir(&staged)?;
        note(&staged, FROM, &image.record())?;
        fs::rename(work.join(DISK), staged.join(DISK))?;
        sync_dir(&staged)?;
        let mut now = image.clone();
        now.licence = Licence::kept();
        now.publish(root)?;
        let kept = fs::rename(&staged, &paid.path).and_then(|()| sync_dir(&dir(root)));
        if let Err(error) = kept {
            image.publish(root)?;
            return Err(error.into());
        }
        Ok(paid)
    }

    /// Makes the image what it was. Only while nobody was asked.
    pub(super) fn undo(self, root: &Path) -> Result<()> {
        self.image.publish(root)?;
        Ok(fs::remove_dir_all(&self.path)?)
    }

    pub(super) fn disk(&self) -> PathBuf {
        self.path.join(DISK)
    }

    /// Whether Microsoft may have been asked.
    pub(super) fn asked(&self) -> bool {
        self.path.join(ASKED).exists()
    }

    /// Before the machine `attempt` asks: what it writes to `disk` stays, whoever deletes the machine.
    pub(super) fn ask(&self, attempt: AttemptId, disk: &Path) -> Result<()> {
        let _ = fs::remove_file(self.path.join(WROTE));
        fs::hard_link(disk, self.path.join(WROTE))?;
        Ok(note(&self.path, ASKED, &attempt.to_string())?)
    }

    pub(super) fn refused(&self, reason: &str) -> io::Result<()> {
        note(&self.path, REFUSED, reason)
    }

    pub(super) fn refusal(&self) -> Option<String> {
        fs::read_to_string(self.path.join(REFUSED)).ok()
    }

    /// Has [`Self::finish`] put what a machine that has ended wrote to `disk` into the copy, as often as it takes: half of it
    /// would be a broken Windows.
    pub(super) fn take(&self, disk: &Path) -> Result<()> {
        fs::hard_link(disk, self.path.join(WROTE))?;
        Ok(sync_dir(&self.path)?)
    }

    /// Puts what the last machine wrote into the copy, without `key`.
    pub(super) fn finish(&self, root: &Path, key: &[u8]) -> Result<()> {
        let path = self.path.join(WROTE);
        if !self.asked() || !path.exists() {
            return Ok(());
        }
        let attempt = fs::read_to_string(self.path.join(ASKED))?;
        // One that outlived its worker still writes.
        if let Ok(attempt) = attempt.parse()
            && vm_dir(root, attempt).exists()
        {
            remove_named(root, attempt)?;
        }
        let wrote = Overlay::open_cut_off(&path)?;
        wipe(&wrote, key)?;
        let disk = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.disk())?;
        wrote.merge(&disk)?;
        fs::remove_file(path)?;
        Ok(sync_dir(&self.path)?)
    }

    /// Microsoft refused, so there is nothing to keep.
    pub(super) fn reject(self, root: &Path, reason: String) -> Result<Image> {
        let mut image = self.image;
        image.licence = Licence::Refused { reason };
        image.publish(root)?;
        fs::remove_dir_all(&self.path)?;
        Ok(image)
    }

    /// Windows says that it is activated: the copy becomes the image.
    pub(super) fn activated(self, root: &Path, licence: Licence) -> Result<Image> {
        let mut image = self.image;
        image.licence = licence;
        let image = build::put(root, &self.path, image)?;
        // It is in its place. What is left here goes with the next image that is made.
        let _ = tidy(root);
        Ok(image)
    }
}

/// Returns once it is on the disk.
fn note(at: &Path, name: &str, text: &str) -> io::Result<()> {
    let staged = at.join(".note");
    let mut file = fs::File::create(&staged)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    fs::rename(staged, at.join(name))?;
    sync_dir(at)
}
