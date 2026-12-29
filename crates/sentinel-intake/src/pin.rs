//! Gives every image that a run names by tag, a job's and its services', the digest that its registry has for it now. A push,
//! a schedule and a run started by hand all go this way, so none of them forgets a place where an image can stand.

use sentinel_pipeline::RunSpec;
use sentinel_store::{
    Error as StoreError,
    secrets::{Login, guarded_login},
};

use crate::images::{Error, Wanted};

/// The questions of one or more runs: one for one name and credential, whichever jobs use it.
#[derive(Default)]
pub struct Questions(Vec<Wanted>);

/// The places in one run that wait for an answer.
pub struct Open(Vec<Place>);

struct Place {
    job: usize,
    /// The position of the job's service, if the image is one's.
    service: Option<usize>,
    question: usize,
}

/// Why an image has no digest.
pub struct Unpinned<'a> {
    /// The field of the pipeline, such as `jobs.test.services.db.image`.
    pub field: String,
    pub why: &'a Error,
}

impl Questions {
    /// Adds what `spec` leaves open. `login` gives the content of the credential a job names, by the job's name and the
    /// secret's. The text inside is the reason why this run cannot be created.
    pub fn of<E>(
        &mut self,
        spec: &RunSpec,
        mut login: impl FnMut(&str, &str) -> Result<Login, E>,
    ) -> Result<Result<Open, String>, E> {
        let mut places = Vec::new();
        for (index, job) in spec.pipeline.jobs.iter().enumerate() {
            let services = spec.services[index].iter().enumerate();
            let mut open = std::iter::once((None, &spec.images[index]))
                .chain(services.map(|(at, image)| (Some(at), image)))
                .filter(|(_, image)| !image.is_pinned())
                .peekable();
            if open.peek().is_none() {
                continue;
            }
            let mut auth = match &job.spec.registry_auth {
                Some(name) => match login(&job.name, name)? {
                    Login::Given(auth) => Some(auth),
                    Login::Missing => None,
                    Login::Guarded => return Ok(Err(guarded_login(&job.name, name))),
                },
                None => None,
            };
            for (service, image) in open {
                let same = self
                    .0
                    .iter()
                    .position(|known| known.image == *image && known.auth == auth);
                let question = same.unwrap_or_else(|| {
                    self.0.push(Wanted {
                        image: image.clone(),
                        auth: auth.clone(),
                    });
                    self.0.len() - 1
                });
                places.push(Place {
                    job: index,
                    service,
                    question,
                });
            }
            if let Some(auth) = &mut auth {
                sentinel_auth::secret::wipe(auth);
            }
        }
        Ok(Ok(Open(places)))
    }

    pub fn wanted(&self) -> &[Wanted] {
        &self.0
    }
}

impl Open {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Writes the `answers` to the questions into the run they were asked for, up to the first one that is none.
    pub fn settle<'a>(
        self,
        spec: &mut RunSpec,
        answers: &'a [Result<String, Error>],
    ) -> Result<Result<(), Unpinned<'a>>, StoreError> {
        for Place {
            job,
            service,
            question,
        } in self.0
        {
            match &answers[question] {
                Ok(digest) => match service {
                    Some(service) => &mut spec.services[job][service],
                    None => &mut spec.images[job],
                }
                .pin(digest)
                .map_err(|_| StoreError::InvalidInput("image digest"))?,
                Err(why) => {
                    let job = &spec.pipeline.jobs[job];
                    let of = service.map_or_default(|service| {
                        format!(".services.{}", job.spec.services[service].name)
                    });
                    return Ok(Err(Unpinned {
                        field: format!("jobs.{}{of}.image", job.name),
                        why,
                    }));
                }
            }
        }
        Ok(Ok(()))
    }
}
