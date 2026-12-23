//! The operating system's word on a certificate, asked before the built-in
//! CA list (DOC-05 TSP-02.01). Windows, macOS and iOS judge the chain
//! themselves; Android and Linux only keep lists of trusted, added and
//! removed CAs, which OpenSSL then applies. Never contacts a server.

use openssl::stack::StackRef;
use openssl::x509::{X509Ref, X509};
use scomm_smime_core::{CertPurpose, ChainStatus, RevocationStatus};

pub(crate) enum OsVerdict {
    Trusted {
        /// The CA was added on this device, by its user or administrator.
        added_by_user: bool,
        /// What the system knows about the certificate, without asking online.
        revocation: RevocationStatus,
        issuer: Option<X509>,
    },
    /// The system knows the CA, and says no.
    Refused(ChainStatus),
    /// The system does not know the CA.
    Unknown,
}

#[cfg(any(windows, target_os = "macos", target_os = "ios"))]
mod platform {
    use std::ptr;

    use super::*;

    #[repr(C)]
    struct Der {
        data: *const u8,
        len: usize,
    }

    #[repr(C)]
    struct Info {
        added_by_user: i32,
        leaf_revoked: i32,
        not_revoked: i32,
        issuer: *mut u8,
        issuer_len: usize,
    }

    extern "C" {
        fn scomm_os_trust(certs: *const Der, count: usize, at: i64, info: *mut Info) -> i32;
        fn scomm_os_trust_free(p: *mut u8);
    }

    pub(crate) fn verdict(
        cert: &X509Ref,
        helpers: &StackRef<X509>,
        _purpose: CertPurpose,
        at: i64,
    ) -> OsVerdict {
        let ders: Vec<Vec<u8>> = std::iter::once(cert)
            .chain(helpers.iter())
            .map(|c| c.to_der().unwrap_or_default())
            .collect();
        let certs: Vec<Der> = ders
            .iter()
            .map(|d| Der { data: d.as_ptr(), len: d.len() })
            .collect();
        let mut info = Info {
            added_by_user: 0,
            leaf_revoked: 0,
            not_revoked: 0,
            issuer: ptr::null_mut(),
            issuer_len: 0,
        };
        let result = unsafe { scomm_os_trust(certs.as_ptr(), certs.len(), at, &mut info) };
        let issuer = (!info.issuer.is_null()).then(|| unsafe {
            let der = std::slice::from_raw_parts(info.issuer, info.issuer_len);
            let issuer = X509::from_der(der).ok();
            scomm_os_trust_free(info.issuer);
            issuer
        });
        match result {
            1 => OsVerdict::Trusted {
                added_by_user: info.added_by_user != 0,
                revocation: if info.leaf_revoked != 0 {
                    RevocationStatus::Revoked
                } else if info.not_revoked != 0 {
                    RevocationStatus::Good
                } else {
                    RevocationStatus::NotChecked
                },
                issuer: issuer.flatten(),
            },
            2 => OsVerdict::Refused(ChainStatus::RefusedBySystem),
            3 => OsVerdict::Refused(ChainStatus::Expired),
            4 => OsVerdict::Refused(ChainStatus::WrongPurpose),
            _ => OsVerdict::Unknown,
        }
    }
}

/// CA lists in files: what Android's own trust store and the Linux
/// distributions read.
#[cfg_attr(
    any(windows, target_os = "macos", target_os = "ios"),
    allow(dead_code)
)]
mod lists {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use openssl::x509::store::X509Store;
    use openssl::x509::{X509PurposeId, X509VerifyResult};

    use super::*;
    use crate::trust::{status_of_error, store, verify};

    /// Where the lists are. A path is a file or a folder of files.
    #[derive(Default)]
    pub(super) struct Sources {
        pub trusted: Vec<PathBuf>,
        /// Added on the device; trusted too.
        pub added: Vec<PathBuf>,
        pub refused: Vec<PathBuf>,
    }

    pub(super) struct Lists {
        trusted: [X509Store; 2],
        refused: Option<[X509Store; 2]>,
        added: Vec<Vec<u8>>,
    }

    impl Lists {
        /// `None` when the system has no list.
        pub(super) fn load(sources: &Sources) -> Option<Self> {
            let read = |paths: &[PathBuf]| -> Vec<X509> {
                paths.iter().flat_map(|p| certificates(p)).collect()
            };
            let (refused, added) = (read(&sources.refused), read(&sources.added));
            let refused_ders: Vec<_> = refused.iter().filter_map(|c| c.to_der().ok()).collect();
            let mut trusted = read(&sources.trusted);
            trusted.extend(added.iter().cloned());
            trusted.retain(|c| c.to_der().is_ok_and(|d| !refused_ders.contains(&d)));
            if trusted.is_empty() {
                return None;
            }
            let stores = |certs: &[X509]| {
                Some([
                    store(certs, X509PurposeId::SMIME_SIGN).ok()?,
                    store(certs, X509PurposeId::SMIME_ENCRYPT).ok()?,
                ])
            };
            Some(Lists {
                trusted: stores(&trusted)?,
                refused: if refused.is_empty() { None } else { stores(&refused) },
                added: added.iter().filter_map(|c| c.to_der().ok()).collect(),
            })
        }

        pub(super) fn verdict(
            &self,
            cert: &X509Ref,
            helpers: &StackRef<X509>,
            purpose: CertPurpose,
        ) -> OsVerdict {
            let i = match purpose {
                CertPurpose::SmimeSign => 0,
                CertPurpose::SmimeEncrypt => 1,
            };
            let chain = match verify(&self.trusted[i], cert, helpers) {
                Ok(chain) => chain,
                Err(()) => return OsVerdict::Unknown,
            };
            if chain.result == X509VerifyResult::OK {
                let root = chain.root.and_then(|r| r.to_der().ok());
                return OsVerdict::Trusted {
                    added_by_user: root.is_some_and(|r| self.added.contains(&r)),
                    revocation: RevocationStatus::NotChecked,
                    issuer: chain.issuer,
                };
            }
            // A chain that fails for another reason than its CA.
            let status = status_of_error(chain.result.as_raw());
            if status != ChainStatus::UntrustedRoot {
                return OsVerdict::Refused(status);
            }
            let refused = self.refused.as_ref().is_some_and(|stores| {
                verify(&stores[i], cert, helpers).is_ok_and(|c| c.result == X509VerifyResult::OK)
            });
            if refused {
                OsVerdict::Refused(ChainStatus::RefusedBySystem)
            } else {
                OsVerdict::Unknown
            }
        }
    }

    fn certificates(path: &Path) -> Vec<X509> {
        let files: Vec<PathBuf> = match fs::read_dir(path) {
            Ok(dir) => dir.flatten().map(|e| e.path()).collect(),
            Err(_) => vec![path.to_path_buf()],
        };
        let out = files
            .iter()
            .filter_map(|f| fs::read(f).ok())
            .flat_map(|bytes| {
                let pem = X509::stack_from_pem(&bytes).unwrap_or_default();
                if pem.is_empty() {
                    X509::from_der(&bytes).into_iter().collect()
                } else {
                    pem
                }
            })
            .collect();
        let _ = openssl::error::ErrorStack::get();
        out
    }

    /// A CA the user adds or removes counts from the next reload on.
    const RELOAD_AFTER: Duration = Duration::from_secs(600);

    type Loaded = Option<(Instant, Option<Arc<Lists>>)>;
    static LISTS: Mutex<Loaded> = Mutex::new(None);

    pub(super) fn current(sources: fn() -> Sources) -> Option<Arc<Lists>> {
        let mut slot = LISTS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, lists)) = slot.as_ref() {
            if at.elapsed() < RELOAD_AFTER {
                return lists.clone();
            }
        }
        let lists = Lists::load(&sources()).map(Arc::new);
        *slot = Some((Instant::now(), lists.clone()));
        lists
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
mod platform {
    use std::path::PathBuf;

    use super::lists::Sources;
    use super::*;

    pub(crate) fn verdict(
        cert: &X509Ref,
        helpers: &StackRef<X509>,
        purpose: CertPurpose,
        _at: i64,
    ) -> OsVerdict {
        match super::lists::current(sources) {
            Some(lists) => lists.verdict(cert, helpers, purpose),
            None => OsVerdict::Unknown,
        }
    }

    /// The folders of Android's TrustedCertificateStore, which every app may
    /// read. The Conscrypt module's list replaces the system one.
    #[cfg(target_os = "android")]
    fn sources() -> Sources {
        let updated = PathBuf::from("/apex/com.android.conscrypt/cacerts");
        let trusted = if updated.is_dir() {
            updated
        } else {
            "/system/etc/security/cacerts".into()
        };
        // An app of a second user of the device has another folder.
        let user = unsafe { libc::getuid() } / 100_000;
        let of_user = |kind: &str| vec![format!("/data/misc/user/{user}/cacerts-{kind}").into()];
        Sources {
            trusted: vec![trusted],
            added: of_user("added"),
            refused: of_user("removed"),
        }
    }

    #[cfg(not(target_os = "android"))]
    fn sources() -> Sources {
        // Fedora keeps a list for e-mail; elsewhere one list serves all.
        let bundles = [
            "/etc/pki/ca-trust/extracted/pem/email-ca-bundle.pem",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/etc/ssl/cert.pem",
        ];
        let bundle = bundles.iter().map(PathBuf::from).find(|p| p.is_file());
        let mut refused: Vec<PathBuf> = vec!["/etc/pki/ca-trust/source/blocklist".into()];
        // Debian marks a CA the administrator switched off with "!".
        let conf = std::fs::read_to_string("/etc/ca-certificates.conf").unwrap_or_default();
        let off = conf.lines().filter_map(|l| l.trim().strip_prefix('!'));
        refused.extend(off.map(|name| PathBuf::from("/usr/share/ca-certificates").join(name)));
        Sources {
            trusted: bundle.into_iter().collect(),
            added: vec![
                "/usr/local/share/ca-certificates".into(),
                "/etc/pki/ca-trust/source/anchors".into(),
            ],
            refused,
        }
    }
}

#[cfg(not(any(
    windows,
    target_os = "macos",
    target_os = "ios",
    target_os = "android",
    target_os = "linux"
)))]
mod platform {
    use super::*;

    pub(crate) fn verdict(
        _: &X509Ref,
        _: &StackRef<X509>,
        _: CertPurpose,
        _: i64,
    ) -> OsVerdict {
        OsVerdict::Unknown
    }
}

pub(crate) use platform::verdict;

#[cfg(test)]
mod tests;
