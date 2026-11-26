//! Validated domain identifiers and display geometry newtypes.
//!
//! All identifiers are validated at construction and deserialization boundaries so
//! path-traversal characters cannot enter jailer chroot paths, profile storage, or SQLite keys.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;
use uuid::Uuid;

/// Maximum allowed byte length for a resource identifier.
pub const MAX_ID_LEN: usize = 128;

/// Validation error returned when a resource identifier or resolution is invalid.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdError {
    /// Identifier string was empty.
    #[error("{kind} must not be empty")]
    Empty {
        /// Human-readable resource kind.
        kind: &'static str,
    },
    /// Identifier exceeded [`MAX_ID_LEN`].
    #[error("{kind} exceeds maximum length of {MAX_ID_LEN} bytes")]
    TooLong {
        /// Human-readable resource kind.
        kind: &'static str,
    },
    /// Identifier contained disallowed characters or path segments.
    #[error("{kind} contains invalid characters: {value}")]
    InvalidCharacters {
        /// Human-readable resource kind.
        kind: &'static str,
        /// The offending input value.
        value: String,
    },
    /// Screen resolution dimensions were outside supported bounds.
    #[error("resolution {width}x{height} is outside supported bounds (320x240..=3840x2160)")]
    InvalidResolution {
        /// Requested width in pixels.
        width: u32,
        /// Requested height in pixels.
        height: u32,
    },
}

fn validate_slug(kind: &'static str, raw: &str) -> Result<(), IdError> {
    if raw.is_empty() {
        return Err(IdError::Empty { kind });
    }
    if raw.len() > MAX_ID_LEN {
        return Err(IdError::TooLong { kind });
    }
    if raw == "." || raw == ".." || raw.contains("..") {
        return Err(IdError::InvalidCharacters {
            kind,
            value: raw.to_owned(),
        });
    }
    let valid = raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid {
        return Err(IdError::InvalidCharacters {
            kind,
            value: raw.to_owned(),
        });
    }
    Ok(())
}

fn validate_image_tag(raw: &str) -> Result<(), IdError> {
    if raw.is_empty() {
        return Err(IdError::Empty { kind: "image tag" });
    }
    if raw.len() > MAX_ID_LEN {
        return Err(IdError::TooLong { kind: "image tag" });
    }
    if raw.contains("..") || raw.starts_with('/') || raw.ends_with('/') {
        return Err(IdError::InvalidCharacters {
            kind: "image tag",
            value: raw.to_owned(),
        });
    }
    let valid = raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'));
    if !valid {
        return Err(IdError::InvalidCharacters {
            kind: "image tag",
            value: raw.to_owned(),
        });
    }
    Ok(())
}

macro_rules! define_slug_id {
    ($name:ident, $kind:literal, $prefix:literal) => {
        #[doc = concat!("Validated ", $kind, " identifier.")]
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Generates a new time-ordered identifier with a stable prefix.
            #[must_use]
            pub fn generate() -> Self {
                Self(format!("{}-{}", $prefix, Uuid::now_v7().simple()))
            }

            /// Parses and validates an identifier from user or wire input.
            pub fn parse(raw: impl Into<String>) -> Result<Self, IdError> {
                let value = raw.into();
                validate_slug($kind, &value)?;
                Ok(Self(value))
            }

            /// Returns the validated identifier string slice.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let raw = String::deserialize(deserializer)?;
                Self::parse(raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_slug_id!(SessionId, "session id", "ses");
define_slug_id!(SnapshotId, "snapshot id", "snp");
define_slug_id!(ProfileId, "profile id", "prf");
define_slug_id!(VmId, "vm id", "vm");

/// Validated versioned image tag (for example `debian-xfce-chromium:2026.12`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct ImageTag(String);

impl ImageTag {
    /// Parses and validates an image tag.
    pub fn parse(raw: impl Into<String>) -> Result<Self, IdError> {
        let value = raw.into();
        validate_image_tag(&value)?;
        Ok(Self(value))
    }

    /// Returns the tag string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns a filesystem-safe directory name for this tag.
    #[must_use]
    pub fn safe_dir_name(&self) -> String {
        self.0.replace(':', "__")
    }
}

impl fmt::Display for ImageTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ImageTag {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ImageTag {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

/// Virtual framebuffer screen resolution in pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Resolution {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

impl Resolution {
    /// Default desktop resolution (`1280x800`).
    pub const WXGA: Self = Self {
        width: 1280,
        height: 800,
    };

    /// Model-aligned compact desktop resolution (`1024x768`).
    pub const XGA: Self = Self {
        width: 1024,
        height: 768,
    };

    /// Creates a new resolution without panicking; validate with [`Self::validate`].
    #[must_use]
    pub const fn new(width: u32, height: u32) -> Self {
        Self { width, height }
    }

    /// Validates that dimensions are within supported bounds (`320x240..=3840x2160`).
    pub fn validate(self) -> Result<Self, IdError> {
        if !(320..=3840).contains(&self.width) || !(240..=2160).contains(&self.height) {
            return Err(IdError::InvalidResolution {
                width: self.width,
                height: self.height,
            });
        }
        Ok(self)
    }
}

impl Default for Resolution {
    fn default() -> Self {
        Self::WXGA
    }
}

impl From<Resolution> for crate::v1::Resolution {
    fn from(value: Resolution) -> Self {
        Self {
            width: value.width,
            height: value.height,
        }
    }
}

impl TryFrom<crate::v1::Resolution> for Resolution {
    type Error = IdError;

    fn try_from(value: crate::v1::Resolution) -> Result<Self, Self::Error> {
        Self::new(value.width, value.height).validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_ids_reject_path_traversal() {
        assert!(ProfileId::parse("../etc/passwd").is_err());
        assert!(ProfileId::parse("acct/42").is_err());
        assert!(ProfileId::parse("").is_err());
        assert!(ProfileId::parse("acct-42").is_ok());
    }

    #[test]
    fn image_tag_allows_colon_and_rejects_slashes() {
        let tag = ImageTag::parse("debian-xfce-chromium:2026.12").expect("valid tag");
        assert_eq!(tag.safe_dir_name(), "debian-xfce-chromium__2026.12");
        assert!(ImageTag::parse("../evil:1").is_err());
        assert!(ImageTag::parse("repo/evil:1").is_err());
    }

    #[test]
    fn resolution_validates_bounds() {
        assert!(Resolution::WXGA.validate().is_ok());
        assert!(Resolution::XGA.validate().is_ok());
        assert!(Resolution::new(100, 100).validate().is_err());
        assert!(Resolution::new(8000, 4000).validate().is_err());
    }
}
