use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(transparent)]
pub struct ProtocolVersion(pub u16);

/// The worker protocol this build speaks. `SUPPORTED_MIN` trails `SUPPORTED_MAX` by what is still served.
/// What a version added is said at its constant: [`CACHE_CREDIT`], [`FETCH_CREDIT`], [`USUAL_TIME`],
/// [`WINDOWS_IMAGES`](crate::windows::WINDOWS_IMAGES) and [`SELF_UPDATE`](crate::update::SELF_UPDATE).
pub const SUPPORTED_MIN: ProtocolVersion = ProtocolVersion(1);
pub const SUPPORTED_MAX: ProtocolVersion = ProtocolVersion(5);

/// From this version on a worker sends the copy of a cache only as fast as the controller takes it. No other worker may
/// send one: what waits to be written would hold up the logs behind it on the same connection, or fill the memory.
pub const CACHE_CREDIT: ProtocolVersion = ProtocolVersion(2);

/// From this version on the controller sends the copy of a cache only as fast as the worker writes it. An older worker
/// gives up a copy that comes faster than its disk takes it, and builds without.
pub const FETCH_CREDIT: ProtocolVersion = ProtocolVersion(3);

/// From this version on a worker is told how long the job usually takes.
pub const USUAL_TIME: ProtocolVersion = ProtocolVersion(3);

/// The most additional checkouts one job may declare, `sentinel_pipeline::schema::MAX_CHECKOUTS`.
pub const MAX_CHECKOUT_SOURCES: usize = 8;
pub const MAX_CHECKOUT_REVISION_BYTES: usize = 64;

pub const MAX_CANCEL_PUSH: usize = 1024;

pub const MAX_PREFETCH_IMAGES: usize = 8;
pub const MAX_PREFETCH_REFERENCE_BYTES: usize = 512;

pub const MAX_PROFILE_LABELS: usize = 16;
const MAX_MISSING_IMAGES: usize = 4;
const MAX_IMAGE_BYTES: usize = 512;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct Capabilities(pub u64);

impl Capabilities {
    pub const NONE: Capabilities = Capabilities(0);
    pub const OCI_ROOTLESS: Capabilities = Capabilities(1 << 0);
    pub const CGROUP_CPU: Capabilities = Capabilities(1 << 1);
    pub const CGROUP_MEMORY: Capabilities = Capabilities(1 << 2);
    pub const CGROUP_PIDS: Capabilities = Capabilities(1 << 3);
    pub const REFLINK: Capabilities = Capabilities(1 << 4);
    /// `/dev/kvm` opened by the worker account and a throwaway VM created.
    pub const KVM: Capabilities = Capabilities(1 << 5);
    /// The worker's host is itself a guest (KVM reached through nested virtualization).
    pub const KVM_NESTED: Capabilities = Capabilities(1 << 6);
    pub const ISOLATION_CONTAINER: Capabilities = Capabilities(1 << 7);
    pub const ISOLATION_MICROVM: Capabilities = Capabilities(1 << 8);
    pub const ISOLATION_NATIVE: Capabilities = Capabilities(1 << 9);
    pub const OS_LINUX: Capabilities = Capabilities(1 << 10);
    pub const OS_WINDOWS: Capabilities = Capabilities(1 << 11);
    /// It can give a job a Docker engine of its own.
    pub const DOCKER: Capabilities = Capabilities(1 << 12);
    /// A job that asks for no isolation gets a microVM here.
    pub const MICROVM_DEFAULT: Capabilities = Capabilities(1 << 13);
    /// Its GitHub runners each run in a microVM.
    pub const MICROVM_RUNNERS: Capabilities = Capabilities(1 << 14);
    /// Its machine has the unit that updates it when it asks.
    pub const UPDATES: Capabilities = Capabilities(1 << 15);
    /// The bits a worker states about what it can run. A worker that states no system is offered no job.
    pub const RUNTIME: Capabilities = Capabilities(
        Self::ISOLATION_CONTAINER.0
            | Self::ISOLATION_MICROVM.0
            | Self::ISOLATION_NATIVE.0
            | Self::OS_LINUX.0
            | Self::OS_WINDOWS.0
            | Self::DOCKER.0
            | Self::MICROVM_DEFAULT.0,
    );

    pub const REQUIRED: Capabilities = Capabilities(
        Self::OCI_ROOTLESS.0 | Self::CGROUP_CPU.0 | Self::CGROUP_MEMORY.0 | Self::CGROUP_PIDS.0,
    );

    pub const fn contains(self, other: Capabilities) -> bool {
        self.0 & other.0 == other.0
    }
    pub const fn union(self, other: Capabilities) -> Capabilities {
        Capabilities(self.0 | other.0)
    }
    pub const fn intersection(self, other: Capabilities) -> Capabilities {
        Capabilities(self.0 & other.0)
    }
    pub const fn difference(self, other: Capabilities) -> Capabilities {
        Capabilities(self.0 & !other.0)
    }
    pub const KNOWN: Capabilities = Capabilities((1 << 16) - 1);

    /// The names of the host-runtime bits set here (`kvm`, `kvm.nested`, `isolation.*`, `os.*`, `docker`), as the plan
    /// and `worker --check` spell them.
    pub fn runtime_names(self) -> Vec<&'static str> {
        [
            (Self::KVM, "kvm"),
            (Self::KVM_NESTED, "kvm.nested"),
            (Self::ISOLATION_CONTAINER, "isolation.container"),
            (Self::ISOLATION_MICROVM, "isolation.microvm"),
            (Self::ISOLATION_NATIVE, "isolation.native"),
            (Self::OS_LINUX, "os.linux"),
            (Self::OS_WINDOWS, "os.windows"),
            (Self::DOCKER, "docker"),
        ]
        .into_iter()
        .filter(|(bit, _)| self.contains(*bit))
        .map(|(_, name)| name)
        .collect()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    X86_64,
    Aarch64,
}

impl Arch {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

/// The one message whose layout can never change: it is read before either side knows the other's version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub protocol_min: ProtocolVersion,
    pub protocol_max: ProtocolVersion,
    pub capabilities: Capabilities,
    pub arch: Arch,
    pub software: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub labels: Vec<String>,
    pub host_id: [u8; 16],
    pub disk_bytes: u64,
    pub availability: Availability,
}

impl Profile {
    pub fn invalid(&self) -> Option<&'static str> {
        if self.labels.len() > MAX_PROFILE_LABELS {
            return Some("labels");
        }
        if self.labels.iter().any(|label| {
            label.is_empty()
                || label.len() > crate::limits::MAX_NAME_BYTES
                || label.as_bytes().iter().any(|b| *b == b'\n' || *b == b'\r')
        }) {
            return Some("label");
        }
        if self.availability.images.len() > crate::limits::MAX_LIST_ITEMS {
            return Some("images");
        }
        let missing = &self.availability.missing_images;
        if missing.len() > MAX_MISSING_IMAGES
            || missing
                .iter()
                .any(|i| i.len() > MAX_IMAGE_BYTES || i.bytes().any(|b| !b.is_ascii_graphic()))
        {
            return Some("missing images");
        }
        None
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Availability {
    pub images: Vec<[u8; 8]>,
    pub cache_bytes: u64,
    pub load_ns: u64,
    /// Images the worker needs beside those that jobs name, and could not fetch or prepare at its last try: the Docker engine's, and
    /// the one its runners start from.
    pub missing_images: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Negotiated {
    pub protocol: ProtocolVersion,
    pub capabilities: Capabilities,
    pub arch: Arch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum Rejected {
    UnsupportedVersion {
        supported_min: ProtocolVersion,
        supported_max: ProtocolVersion,
        upgrade_worker: bool,
    },
    /// Required capabilities the worker did not advertise.
    MissingCapabilities { missing: Capabilities },
    /// `protocol_min > protocol_max`.
    InvalidRange,
}

pub const fn negotiate(hello: &Hello) -> Result<Negotiated, Rejected> {
    if hello.protocol_min.0 > hello.protocol_max.0 {
        return Err(Rejected::InvalidRange);
    }
    let low = if hello.protocol_min.0 > SUPPORTED_MIN.0 {
        hello.protocol_min
    } else {
        SUPPORTED_MIN
    };
    let high = if hello.protocol_max.0 < SUPPORTED_MAX.0 {
        hello.protocol_max
    } else {
        SUPPORTED_MAX
    };
    if low.0 > high.0 {
        return Err(Rejected::UnsupportedVersion {
            supported_min: SUPPORTED_MIN,
            supported_max: SUPPORTED_MAX,
            upgrade_worker: hello.protocol_max.0 < SUPPORTED_MIN.0,
        });
    }
    let known = hello.capabilities.intersection(Capabilities::KNOWN);
    let missing = Capabilities::REQUIRED.difference(known);
    if missing.0 != 0 {
        return Err(Rejected::MissingCapabilities { missing });
    }
    Ok(Negotiated {
        protocol: high,
        capabilities: known,
        arch: hello.arch,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hello(min: u16, max: u16, caps: Capabilities) -> Hello {
        Hello {
            protocol_min: ProtocolVersion(min),
            protocol_max: ProtocolVersion(max),
            capabilities: caps,
            arch: Arch::X86_64,
            software: "sentinel-worker 0.1.0-dev".into(),
        }
    }

    #[test]
    fn picks_highest_common_version_and_masks_unknown_bits() {
        let future_bit = Capabilities(1 << 40);
        let h = hello(
            1,
            SUPPORTED_MAX.0,
            Capabilities::REQUIRED
                .union(Capabilities::REFLINK)
                .union(future_bit),
        );
        let n = negotiate(&h).unwrap();
        assert_eq!(n.protocol, SUPPORTED_MAX);
        // A later worker that still speaks this build's version is met there.
        let newer = hello(1, SUPPORTED_MAX.0 + 3, Capabilities::REQUIRED);
        assert_eq!(negotiate(&newer).unwrap().protocol, SUPPORTED_MAX);
        assert!(n.capabilities.contains(Capabilities::REFLINK));
        assert!(!n.capabilities.contains(future_bit));
    }

    #[test]
    fn runtime_bits_survive_negotiation_and_are_never_required() {
        let kvm = Capabilities::REQUIRED
            .union(Capabilities::KVM)
            .union(Capabilities::KVM_NESTED)
            .union(Capabilities::ISOLATION_CONTAINER)
            .union(Capabilities::ISOLATION_MICROVM)
            .union(Capabilities::OS_LINUX);
        let n = negotiate(&hello(1, 1, kvm)).unwrap();
        assert_eq!(
            n.capabilities.runtime_names(),
            [
                "kvm",
                "kvm.nested",
                "isolation.container",
                "isolation.microvm",
                "os.linux"
            ]
        );
        // A worker with no KVM still negotiates: the bits are placement facts.
        assert!(negotiate(&hello(1, 1, Capabilities::REQUIRED)).is_ok());
        assert_eq!(
            Capabilities::REQUIRED.intersection(Capabilities::RUNTIME),
            Capabilities::NONE
        );
        // Every defined bit is known, so none is masked; `kvm` and `kvm.nested` are not in RUNTIME because
        // they describe the host, not what a job may ask for.
        for bit in [
            Capabilities::KVM,
            Capabilities::KVM_NESTED,
            Capabilities::OS_WINDOWS,
            Capabilities::ISOLATION_NATIVE,
            Capabilities::DOCKER,
            Capabilities::MICROVM_DEFAULT,
            Capabilities::MICROVM_RUNNERS,
            Capabilities::UPDATES,
        ] {
            assert!(Capabilities::KNOWN.contains(bit));
        }
        assert!(!Capabilities::RUNTIME.contains(Capabilities::KVM));
        assert!(!Capabilities::RUNTIME.contains(Capabilities::KVM_NESTED));
    }

    #[test]
    fn version_mismatch_says_who_must_upgrade() {
        assert_eq!(
            negotiate(&hello(
                SUPPORTED_MAX.0 + 1,
                SUPPORTED_MAX.0 + 2,
                Capabilities::REQUIRED
            )),
            Err(Rejected::UnsupportedVersion {
                supported_min: SUPPORTED_MIN,
                supported_max: SUPPORTED_MAX,
                upgrade_worker: false
            })
        );
        assert_eq!(
            negotiate(&hello(0, 0, Capabilities::REQUIRED)),
            Err(Rejected::UnsupportedVersion {
                supported_min: SUPPORTED_MIN,
                supported_max: SUPPORTED_MAX,
                upgrade_worker: true
            })
        );
        assert_eq!(
            negotiate(&hello(2, 1, Capabilities::REQUIRED)),
            Err(Rejected::InvalidRange)
        );
    }

    #[test]
    fn missing_required_capabilities_are_named() {
        let partial = Capabilities::OCI_ROOTLESS.union(Capabilities::CGROUP_CPU);
        assert_eq!(
            negotiate(&hello(1, 1, partial)),
            Err(Rejected::MissingCapabilities {
                missing: Capabilities::CGROUP_MEMORY.union(Capabilities::CGROUP_PIDS)
            })
        );
    }

    #[test]
    fn profile_bounds_are_checked() {
        let mut profile = Profile::default();
        assert_eq!(profile.invalid(), None);
        profile.labels = vec!["linux".to_string(); MAX_PROFILE_LABELS + 1];
        assert_eq!(profile.invalid(), Some("labels"));
        profile.labels = vec!["bad\nlabel".to_string()];
        assert_eq!(profile.invalid(), Some("label"));
        profile.labels = vec!["ok".to_string()];
        assert_eq!(profile.invalid(), None);
        profile.availability.images = vec![[0u8; 8]; crate::limits::MAX_LIST_ITEMS + 1];
        assert_eq!(profile.invalid(), Some("images"));
        profile.availability.images.clear();
        for missing in [
            vec!["i".to_owned(); 5],
            vec!["i".repeat(513)],
            vec!["a\nb".into()],
        ] {
            profile.availability.missing_images = missing;
            assert_eq!(profile.invalid(), Some("missing images"));
        }
    }

    #[test]
    fn profile_round_trips_and_absent_fields_default() {
        let profile = Profile {
            labels: vec!["linux".to_string(), "gpu".to_string()],
            host_id: [7u8; 16],
            disk_bytes: 1 << 30,
            availability: Availability {
                images: vec![[1, 2, 3, 4, 5, 6, 7, 8]],
                cache_bytes: 1024,
                load_ns: 5,
                missing_images: vec!["registry.example/engine@sha256:1".into()],
            },
        };
        let bytes = postcard::to_allocvec(&profile).unwrap();
        assert_eq!(postcard::from_bytes::<Profile>(&bytes).unwrap(), profile);
        let sparse: Profile = serde_json::from_str(r#"{"labels":["linux"]}"#).unwrap();
        assert_eq!(sparse.labels, vec!["linux".to_string()]);
        assert_eq!(sparse.host_id, [0u8; 16]);
        assert_eq!(sparse.disk_bytes, 0);
        assert_eq!(sparse.availability, Availability::default());
    }

    #[test]
    fn wire_shapes_are_stable() {
        let r = Rejected::MissingCapabilities {
            missing: Capabilities::CGROUP_PIDS,
        };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"reason":"missing_capabilities","missing":8}"#
        );
        let h = hello(1, 1, Capabilities::REQUIRED);
        let json = serde_json::to_string(&h).unwrap();
        assert_eq!(
            json,
            r#"{"protocol_min":1,"protocol_max":1,"capabilities":15,"arch":"x86_64","software":"sentinel-worker 0.1.0-dev"}"#
        );
        assert_eq!(serde_json::from_str::<Hello>(&json).unwrap(), h);
    }
}
