//! Builders for session specifications, proxy configuration, screenshots, exec, and recordings.

use std::fmt;
use std::time::Duration;

use kevin_proto::v1;
use kevin_proto::{ImageTag, ProfileId, Resolution};
use secrecy::{ExposeSecret, SecretString};
use url::Url;

use crate::error::{Error, ErrorCode, Result};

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

impl SessionSpec {
    /// Creates a desktop session specification with default v1 sizing (`2 vCPU`, `2048 MiB`, `1280x800`, `30 min` TTL).
    #[must_use]
    pub fn desktop(image: impl Into<String>) -> Self {
        Self {
            image: image.into(),
            vcpus: 2,
            memory_mib: 2048,
            disk_mib: 4096,
            resolution: Resolution::WXGA,
            ttl: Duration::from_secs(30 * 60),
            proxy: None,
            profile: None,
            warm_pool: true,
            recording: Recording::none(),
        }
    }

    /// Creates a headless coding session with the same default sizing as [`Self::desktop`].
    ///
    /// The coding image has no display and no Chromium profile. Video recording stays off.
    #[must_use]
    pub fn coding(image: impl Into<String>) -> Self {
        Self::desktop(image)
    }

    /// Sets the number of virtual CPUs (`1..=16`).
    #[must_use]
    pub const fn vcpus(mut self, count: u32) -> Self {
        self.vcpus = count;
        self
    }

    /// Sets guest RAM in MiB (`512..=16384`).
    #[must_use]
    pub const fn memory_mib(mut self, mib: u32) -> Self {
        self.memory_mib = mib;
        self
    }

    /// Sets the writable overlay disk capacity in MiB.
    #[must_use]
    pub const fn disk_mib(mut self, mib: u32) -> Self {
        self.disk_mib = mib;
        self
    }

    /// Sets the virtual display resolution.
    #[must_use]
    pub const fn resolution(mut self, resolution: Resolution) -> Self {
        self.resolution = resolution;
        self
    }

    /// Forces all guest TCP and DNS egress through the given upstream proxy.
    #[must_use]
    pub fn proxy(mut self, proxy: ProxyConfig) -> Self {
        self.proxy = Some(proxy);
        self
    }

    /// Attaches a persistent, single-lease Chromium profile volume by ID.
    #[must_use]
    pub fn profile(mut self, profile_id: impl Into<String>) -> Self {
        self.profile = Some(profile_id.into());
        self
    }

    /// Controls whether `kevind` may fulfill this request from the warm pool.
    #[must_use]
    pub const fn warm_pool(mut self, enabled: bool) -> Self {
        self.warm_pool = enabled;
        self
    }

    /// Sets the automatic expiration time-to-live for the session.
    #[must_use]
    pub const fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Configures host-side video and post-action screenshot recording.
    #[must_use]
    pub const fn record(mut self, recording: Recording) -> Self {
        self.recording = recording;
        self
    }

    pub(crate) fn to_proto(&self) -> Result<v1::CreateSessionRequest> {
        let image = ImageTag::parse(self.image.clone())?;
        if !(1..=16).contains(&self.vcpus) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "vcpus must be between 1 and 16",
                false,
            ));
        }
        if !(512..=16_384).contains(&self.memory_mib) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "memory_mib must be between 512 and 16384",
                false,
            ));
        }
        let resolution = self.resolution.validate()?;
        let profile_id = match &self.profile {
            Some(raw) => ProfileId::parse(raw.clone())?.as_str().to_owned(),
            None => String::new(),
        };
        let proxy = match &self.proxy {
            Some(cfg) => Some(cfg.to_proto()?),
            None => None,
        };
        Ok(v1::CreateSessionRequest {
            image: image.as_str().to_owned(),
            vcpus: self.vcpus,
            memory_mib: self.memory_mib,
            disk_mib: self.disk_mib,
            resolution: Some(resolution.into()),
            ttl_secs: self.ttl.as_secs().max(1),
            proxy,
            profile_id,
            use_warm_pool: self.warm_pool,
            recording: Some(self.recording.to_proto()),
        })
    }
}

/// Output image format for screenshots.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ImageFormat {
    /// Lossless PNG encoding.
    #[default]
    Png,
    /// Lossy JPEG encoding.
    Jpeg {
        /// Encoder quality `1..=100`.
        quality: u8,
    },
}

/// Rectangular crop region in screen pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    /// Left offset in pixels.
    pub x: u32,
    /// Top offset in pixels.
    pub y: u32,
    /// Region width in pixels.
    pub width: u32,
    /// Region height in pixels.
    pub height: u32,
}

/// Options for capturing a desktop screenshot.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScreenshotOptions {
    /// Output image encoding format.
    pub format: ImageFormat,
    /// Optional crop region.
    pub region: Option<Rect>,
    /// Optional downscale target resolution.
    pub downscale: Option<Resolution>,
}

impl ScreenshotOptions {
    /// Default full-screen PNG capture.
    #[must_use]
    pub const fn png() -> Self {
        Self {
            format: ImageFormat::Png,
            region: None,
            downscale: None,
        }
    }

    /// Full-screen JPEG capture at `quality` (`1..=100`).
    #[must_use]
    pub const fn jpeg(quality: u8) -> Self {
        Self {
            format: ImageFormat::Jpeg { quality },
            region: None,
            downscale: None,
        }
    }

    /// Crops the screenshot to `region`.
    #[must_use]
    pub const fn region(mut self, region: Rect) -> Self {
        self.region = Some(region);
        self
    }

    /// Downscales the captured image to `resolution`.
    #[must_use]
    pub const fn downscale(mut self, resolution: Resolution) -> Self {
        self.downscale = Some(resolution);
        self
    }
}

/// Command execution builder for [`crate::Session::exec_command`].
#[derive(Debug, Clone)]
pub struct ExecCommand {
    /// Program and arguments (executed directly without an implicit shell).
    pub argv: Vec<String>,
    /// Optional environment variable overrides.
    pub env: Vec<(String, String)>,
    /// Optional working directory inside the guest.
    pub cwd: Option<String>,
    /// Optional command timeout.
    pub timeout: Duration,
}

impl ExecCommand {
    /// Builds a command from an iterator of argument strings.
    #[must_use]
    pub fn new<I, S>(argv: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            argv: argv.into_iter().map(Into::into).collect(),
            env: Vec::new(),
            cwd: None,
            timeout: Duration::from_secs(60),
        }
    }

    /// Adds an environment variable for this invocation.
    #[must_use]
    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    /// Sets the guest working directory.
    #[must_use]
    pub fn cwd(mut self, dir: impl Into<String>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    /// Sets the execution timeout.
    #[must_use]
    pub const fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// Warm pool configuration entry for a single desktop image.
#[derive(Debug, Clone)]
pub struct WarmPoolTarget {
    /// Versioned image tag.
    pub image: String,
    /// Minimum warm VMs maintained in the background.
    pub min_size: u32,
    /// Maximum warm VMs permitted for this image.
    pub max_size: u32,
    /// vCPU count per pooled VM.
    pub vcpus: u32,
    /// Guest RAM in MiB per pooled VM.
    pub memory_mib: u32,
    /// Display resolution per pooled VM.
    pub resolution: Resolution,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_debug_redacts_password() {
        let proxy = ProxyConfig::socks5("proxy.internal:1080").auth("alice", "super-secret-pw");
        let rendered = format!("{proxy:?}");
        assert!(!rendered.contains("super-secret-pw"));
        assert!(!rendered.contains("alice"));
        assert!(rendered.contains("has_auth: true"));
    }

    #[test]
    fn session_spec_rejects_invalid_vcpus_and_profile() {
        let bad_vcpu = SessionSpec::desktop("debian-xfce-chromium:2026.12").vcpus(0);
        assert!(bad_vcpu.to_proto().is_err());

        let bad_profile = SessionSpec::desktop("debian-xfce-chromium:2026.12").profile("../escape");
        assert!(bad_profile.to_proto().is_err());
    }
}
