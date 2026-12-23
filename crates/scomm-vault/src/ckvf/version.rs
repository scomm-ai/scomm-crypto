//! Container versions. "1.1" marks a hybrid Identity Key.

pub const CONTAINER_VERSION: &str = "1.0";
pub const CONTAINER_VERSION_HYBRID: &str = "1.1";

pub fn can_read_version(version: &str) -> bool {
    version == CONTAINER_VERSION || version == CONTAINER_VERSION_HYBRID
}

pub fn write_version(msk_algorithm: &str) -> &'static str {
    if msk_algorithm == super::types::MSK_HYBRID {
        CONTAINER_VERSION_HYBRID
    } else {
        CONTAINER_VERSION
    }
}
