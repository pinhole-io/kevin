//! Builders for session specifications, proxy configuration, screenshots, exec, and recordings.

use std::fmt;
use std::time::Duration;

use kevin_proto::v1;
use kevin_proto::{ImageTag, ProfileId, Resolution};
use secrecy::{ExposeSecret, SecretString};
use url::Url;

use crate::error::{Error, ErrorCode, Result};

mod exec;

pub use exec::{ExecCommand, ImageFormat, Rect, ScreenshotOptions, WarmPoolTarget};

/// Upstream proxy protocol supported per session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyScheme {
    /// HTTP `CONNECT` proxy.
    Http,
    /// SOCKS5 proxy.
    Socks5,
}

/// Per-session upstream proxy configuration.
///
/// Credentials are stored in [`SecretString`] and redacted from [`fmt::Debug`].
#[derive(Clone)]
pub struct ProxyConfig {
    scheme: ProxyScheme,
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<SecretString>,
    timezone: Option<String>,
    locale: Option<String>,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("has_auth", &self.username.is_some())
            .field("timezone", &self.timezone)
            .field("locale", &self.locale)
            .finish()
    }
}

impl ProxyConfig {
    /// Builds a `SOCKS5` proxy config from `"host:port"`.
    #[must_use]
    pub fn socks5(endpoint: impl Into<String>) -> Self {
        let (host, port) = split_host_port(&endpoint.into(), 1080);
        Self {
            scheme: ProxyScheme::Socks5,
            host,
            port,
            username: None,
            password: None,
            timezone: None,
            locale: None,
        }
    }

    /// Builds an `HTTP CONNECT` proxy config from `"host:port"`.
    #[must_use]
    pub fn http(endpoint: impl Into<String>) -> Self {
        let (host, port) = split_host_port(&endpoint.into(), 8080);
        Self {
            scheme: ProxyScheme::Http,
            host,
            port,
            username: None,
            password: None,
            timezone: None,
            locale: None,
        }
    }

    /// Parses a full proxy URL (`socks5://user:pass@host:1080` or `http://host:8080`).
    pub fn parse_url(raw: &str) -> Result<Self> {
        let url = Url::parse(raw).map_err(|err| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("invalid proxy URL: {err}"),
                false,
            )
        })?;
        let scheme = match url.scheme() {
            "http" => ProxyScheme::Http,
            "socks5" | "socks5h" => ProxyScheme::Socks5,
            other => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("unsupported proxy scheme '{other}'"),
                    false,
                ));
            }
        };
        let host = url
            .host_str()
            .ok_or_else(|| Error::new(ErrorCode::InvalidArgument, "proxy URL missing host", false))?
            .to_owned();
        let default_port = match scheme {
            ProxyScheme::Http => 8080,
            ProxyScheme::Socks5 => 1080,
        };
        let port = url.port().unwrap_or(default_port);
        let username = (!url.username().is_empty()).then(|| url.username().to_owned());
        let password = url
            .password()
            .map(|p| SecretString::new(p.to_owned().into()));
        Ok(Self {
            scheme,
            host,
            port,
            username,
            password,
            timezone: None,
            locale: None,
        })
    }

    /// Attaches username/password authentication credentials to the proxy.
    #[must_use]
    pub fn auth(mut self, username: impl Into<String>, password: impl Into<String>) -> Self {
        self.username = Some(username.into());
        self.password = Some(SecretString::new(password.into().into()));
        self
    }

    /// Sets the guest IANA timezone (for example `"America/New_York"`) to match proxy geography.
    #[must_use]
    pub fn timezone(mut self, tz: impl Into<String>) -> Self {
        self.timezone = Some(tz.into());
        self
    }

    /// Sets the guest locale (for example `"en_US.UTF-8"`) to match proxy geography.
    #[must_use]
    pub fn locale(mut self, locale: impl Into<String>) -> Self {
        self.locale = Some(locale.into());
        self
    }

    pub(crate) fn to_proto(&self) -> Result<v1::ProxyConfig> {
        if self.host.trim().is_empty() || self.port == 0 {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "proxy host and non-zero port are required",
                false,
            ));
        }
        Ok(v1::ProxyConfig {
            scheme: match self.scheme {
                ProxyScheme::Http => v1::ProxyScheme::Http as i32,
                ProxyScheme::Socks5 => v1::ProxyScheme::Socks5 as i32,
            },
            host: self.host.clone(),
            port: u32::from(self.port),
            username: self.username.clone().unwrap_or_default(),
            password: self
                .password
                .as_ref()
                .map(|s| s.expose_secret().to_owned())
                .unwrap_or_default(),
            timezone: self.timezone.clone().unwrap_or_default(),
            locale: self.locale.clone().unwrap_or_default(),
        })
    }
}

fn split_host_port(endpoint: &str, default_port: u16) -> (String, u16) {
    if let Some((host, port_str)) = endpoint.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
    {
        return (host.trim_matches(['[', ']']).to_owned(), port);
    }
    (endpoint.to_owned(), default_port)
}

/// Recording options enabled for a session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Recording {
    /// Record an H.264 MP4 video on the host from the RFB frame stream.
    pub video_mp4: bool,
    /// Capture and store a screenshot linked to each action event.
    pub screenshot_per_action: bool,
}

impl Recording {
    /// Enables host-side H.264 MP4 recording.
    #[must_use]
    pub const fn video() -> Self {
        Self {
            video_mp4: true,
            screenshot_per_action: false,
        }
    }

    /// Disables all optional media recording (events.jsonl is always recorded).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            video_mp4: false,
            screenshot_per_action: false,
        }
    }

    /// Enables post-action screenshots without host video recording.
    #[must_use]
    pub const fn screenshots_only() -> Self {
        Self {
            video_mp4: false,
            screenshot_per_action: true,
        }
    }

    /// Also captures a screenshot after every [`crate::Action`] linked to its event log entry.
    #[must_use]
    pub const fn screenshot_per_action(mut self) -> Self {
        self.screenshot_per_action = true;
        self
    }

    pub(crate) fn to_proto(self) -> v1::RecordingConfig {
        v1::RecordingConfig {
            video_mp4: self.video_mp4,
            screenshot_per_action: self.screenshot_per_action,
        }
    }
}

/// Specification builder for creating a new desktop microVM session.
#[derive(Debug, Clone)]
pub struct SessionSpec {
    image: String,
    vcpus: u32,
    memory_mib: u32,
    disk_mib: u32,
    resolution: Resolution,
    ttl: Duration,
    proxy: Option<ProxyConfig>,
    profile: Option<String>,
    warm_pool: bool,
    recording: Recording,
}

#[cfg(test)]
mod tests;
