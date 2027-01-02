//! The application's own data in a vault, and how two copies of it merge.

use std::collections::BTreeSet;

use serde_json::{json, Map, Value};

use crate::ckvf::registries::status_severity;
use crate::ckvf::types::{Extension, KeyRecord, VaultPayload};
use crate::ckvf::vault::get_key;

const PREFIX: &str = "priv:scomm.";
/// Slot id to device name.
pub const DEVICES: &str = "priv:scomm.devices";
/// Key id to its passphrase, and pending certificate requests to their
/// private keys. Never leaves the engine.
pub const KEY_SECRETS: &str = "priv:scomm.key-secrets";
/// When each key's status was last set, and by which device.
pub const STATUS_CLOCK: &str = "priv:scomm.status-clock";

pub fn is_app_extension(id: &str) -> bool {
    id.starts_with(PREFIX)
}

/// Key metadata is spread over 16 extensions, as one has a size limit.
pub fn key_metadata_id(key_id: &str) -> String {
    let bucket = key_id.bytes().next().unwrap_or(0) % 16;
    format!("{PREFIX}keys.{bucket:x}")
}

pub fn is_key_metadata(id: &str) -> bool {
    id.strip_prefix(PREFIX)
        .is_some_and(|name| name.starts_with("keys."))
}

pub fn map<'a>(payload: &'a VaultPayload, id: &str) -> Option<&'a Map<String, Value>> {
    let extension = payload.extensions.iter().find(|e| e.id == id)?;
    extension.data.as_object()
}

/// Sets or, with an empty map, removes an extension; the list stays sorted.
pub fn set(payload: &mut VaultPayload, id: &str, data: Map<String, Value>) {
    payload.extensions.retain(|e| e.id != id);
    if data.is_empty() {
        return;
    }
    let at = payload
        .extensions
        .partition_point(|e| e.id.as_str() < id);
    payload.extensions.insert(
        at,
        Extension {
            id: id.into(),
            critical: false,
            data: Value::Object(data),
        },
    );
}

pub fn edit(payload: &mut VaultPayload, id: &str, change: impl FnOnce(&mut Map<String, Value>)) {
    let mut data = map(payload, id).cloned().unwrap_or_default();
    change(&mut data);
    set(payload, id, data);
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {
    status: String,
    time_ms: i64,
    counter: i64,
    device_id: String,
}

impl Stamp {
    fn parse(value: &Value) -> Option<Self> {
        let number = |name: &str| value.get(name)?.as_i64().filter(|n| *n >= 0);
        let text = |name: &str| Some(value.get(name)?.as_str()?.to_string());
        Some(Self {
            status: text("status")?,
            time_ms: number("time_ms")?,
            counter: number("counter")?,
            device_id: text("device_id")?,
        })
    }

    fn to_json(&self) -> Value {
        json!({
            "status": self.status,
            "time_ms": self.time_ms,
            "counter": self.counter,
            "device_id": self.device_id,
        })
    }

    fn order(&self) -> (i64, i64, &str) {
        (self.time_ms, self.counter, &self.device_id)
    }
}

fn stamp_of(payload: &VaultPayload, key_id: &str) -> Option<Stamp> {
    Stamp::parse(map(payload, STATUS_CLOCK)?.get(key_id)?)
}

/// Records that `device` set the key's status now. A clock that runs behind
/// one already seen counts on from that one.
pub fn stamp_status(payload: &mut VaultPayload, key_id: &str, device: &str, now_ms: i64) {
    let Some(status) = get_key(payload, key_id).map(|k| k.status.clone()) else {
        return;
    };
    let latest = map(payload, STATUS_CLOCK)
        .into_iter()
        .flat_map(|clock| clock.values())
        .filter_map(Stamp::parse)
        .map(|s| (s.time_ms, s.counter))
        .max();
    let (time_ms, counter) = match latest {
        Some((time, counter)) if time >= now_ms => (time, counter + 1),
        _ => (now_ms, 0),
    };
    let stamp = Stamp {
        status,
        time_ms,
        counter,
        device_id: device.into(),
    };
    edit(payload, STATUS_CLOCK, |clock| {
        clock.insert(key_id.into(), stamp.to_json());
    });
}

/// The status every key gets when two copies of a vault merge.
#[derive(Default)]
pub struct Resolution {
    statuses: Vec<(String, String)>,
    stamps: Map<String, Value>,
    /// Active on one side, but retired later on the other.
    retired: BTreeSet<String>,
}

pub fn is_final(status: &str) -> bool {
    matches!(status, "revoked" | "compromised")
}

pub fn resolve_statuses(a: &VaultPayload, b: &VaultPayload) -> Resolution {
    let mut ids: BTreeSet<&str> = BTreeSet::new();
    for payload in [a, b] {
        ids.extend(payload.keys.iter().map(|k| k.absolute_key_id.as_str()));
        ids.extend(
            map(payload, STATUS_CLOCK)
                .into_iter()
                .flat_map(|clock| clock.keys().map(String::as_str)),
        );
    }
    let mut found = Resolution::default();
    for id in ids {
        let status = |payload| get_key(payload, id).map(|k| k.status.as_str());
        let (status_a, status_b) = (status(a), status(b));
        let (stamp_a, stamp_b) = (stamp_of(a, id), stamp_of(b, id));
        let merged = match (status_a, status_b) {
            (Some(x), Some(y)) => {
                let greater = if status_severity(x) >= status_severity(y) {
                    x
                } else {
                    y
                };
                let stamped = |stamp: &Option<Stamp>, status: &str| {
                    stamp.clone().filter(|s| s.status == status)
                };
                match (stamped(&stamp_a, x), stamped(&stamp_b, y)) {
                    _ if is_final(x) || is_final(y) => Some(greater),
                    (Some(sa), Some(sb)) if sa.order() >= sb.order() => Some(x),
                    (Some(_), Some(_)) => Some(y),
                    _ => Some(greater),
                }
            }
            (one, other) => one.or(other),
        };
        if let Some(merged) = merged {
            found.statuses.push((id.into(), merged.into()));
            if merged == "retired" && [status_a, status_b].contains(&Some("active")) {
                found.retired.insert(id.into());
            }
        }
        let stamps: Vec<Stamp> = [stamp_a, stamp_b].into_iter().flatten().collect();
        let latest = |matching: bool| {
            stamps
                .iter()
                .filter(|s| !matching || Some(s.status.as_str()) == merged)
                .max_by(|x, y| x.order().cmp(&y.order()))
        };
        if let Some(stamp) = latest(true).or_else(|| latest(false)) {
            found.stamps.insert(id.into(), stamp.to_json());
        }
    }
    found
}

pub fn apply_resolution(payload: &mut VaultPayload, resolution: &Resolution) {
    for (id, status) in &resolution.statuses {
        if let Some(key) = find_mut(&mut payload.keys, id) {
            key.status = status.clone();
        }
    }
    set(payload, STATUS_CLOCK, resolution.stamps.clone());
    for purposes in payload.preferred_keys.values_mut() {
        if let Some(purposes) = purposes.as_object_mut() {
            purposes.retain(|_, id| !id.as_str().is_some_and(|i| resolution.retired.contains(i)));
        }
    }
    payload
        .preferred_keys
        .retain(|_, p| p.as_object().is_some_and(|p| !p.is_empty()));
}

fn find_mut<'a>(keys: &'a mut [KeyRecord], id: &str) -> Option<&'a mut KeyRecord> {
    keys.iter_mut().find(|k| k.absolute_key_id == id)
}
