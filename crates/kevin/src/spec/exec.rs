use super::*;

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
