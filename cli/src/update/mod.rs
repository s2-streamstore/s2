//! Once-daily reminder when a newer s2-cli release is available on GitHub,
//! and the `s2 update` command that acts on it (see [`apply`]).

pub mod apply;
pub mod channel;

use std::{
    io::IsTerminal,
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use channel::InstallChannel;
pub use channel::{long_version, user_agent};
use colored::Colorize;
use semver::Version;
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

const CLI_TAG_PREFIX: &str = "s2-cli-v";
const CHECKSUMS_ASSET: &str = "SHA256SUMS";
/// Target triple this binary was built for, stamped by `build.rs`.
const TARGET: &str = env!("S2_TARGET");
const CHECK_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);
const FETCH_TIMEOUT: Duration = Duration::from_secs(3);

const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Repository to pull releases from; overridable via `S2_REPO` to match
/// `install.sh` (useful for forks and testing).
fn repo() -> String {
    repo_from(std::env::var("S2_REPO").ok())
}

fn repo_from(env_value: Option<String>) -> String {
    env_value
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "s2-streamstore/s2".to_string())
}

fn asset_name() -> String {
    format!("s2-{TARGET}.zip")
}

// The largest page GitHub allows: every component in this workspace cuts a
// release per cycle, so a CLI tag must stay findable several cycles back.
fn releases_api_url() -> String {
    format!(
        "https://api.github.com/repos/{}/releases?per_page=100",
        repo()
    )
}

/// Timestamp and result of the last release lookup, so at most one lookup
/// (and one reminder) happens per [`CHECK_INTERVAL`].
#[derive(Serialize, Deserialize)]
struct CheckState {
    checked_at: u64,
    latest_version: String,
    /// Version the user asked to stop being reminded about, via
    /// `s2 update --skip`. Reminders resume once a release newer than this
    /// appears.
    #[serde(default)]
    skipped_version: Option<String>,
}

fn state_path() -> Option<PathBuf> {
    let mut path = dirs::cache_dir()?;
    path.push("s2");
    path.push("cli-update-check.toml");
    Some(path)
}

fn load_state(path: &PathBuf) -> Option<CheckState> {
    toml::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

fn save_state(path: &PathBuf, state: &CheckState) {
    let Ok(contents) = toml::to_string(state) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, contents);
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// Start the update check in the background, or return `None` when it should
/// not run:
///
/// - opted out via `S2_NO_UPDATE_CHECK`,
/// - stderr is not a terminal,
/// - running from the Docker image, where the binary is immutable and image tags are pinned
///   deliberately.
pub fn spawn_check() -> Option<JoinHandle<Option<Version>>> {
    if std::env::var_os("S2_NO_UPDATE_CHECK").is_some()
        || !std::io::stderr().is_terminal()
        || channel::detect() == channel::InstallChannel::Docker
    {
        return None;
    }
    Some(tokio::spawn(check()))
}

/// Return the latest released version if it is newer than the current one,
/// has not been skipped, and no check has run within [`CHECK_INTERVAL`].
async fn check() -> Option<Version> {
    let path = state_path()?;
    let now = unix_now();
    let state = load_state(&path);
    if let Some(state) = &state
        && now.saturating_sub(state.checked_at) < CHECK_INTERVAL.as_secs()
    {
        return None;
    }
    let skipped = state.as_ref().and_then(|s| s.skipped_version.clone());
    let fetched = fetch_latest(channel::detect()).await.found();
    // Record the attempt even on fetch failure, so an unreachable GitHub does
    // not turn into a lookup on every invocation. Preserve any skip marker.
    let latest_version = fetched
        .as_ref()
        .map(ToString::to_string)
        .or_else(|| state.map(|s| s.latest_version))
        .unwrap_or_default();
    save_state(
        &path,
        &CheckState {
            checked_at: now,
            latest_version,
            skipped_version: skipped.clone(),
        },
    );
    let latest = fetched?;
    // A skip only silences that exact version; a newer release resumes nagging.
    if skipped.as_deref() == Some(latest.to_string().as_str()) {
        return None;
    }
    let current = Version::parse(CURRENT_VERSION).ok()?;
    (latest > current).then_some(latest)
}

/// Persist a request (from `s2 update --skip`) to stop reminding about
/// `version`. Returns whether the marker was written.
pub fn skip_version(version: &Version) -> bool {
    let Some(path) = state_path() else {
        return false;
    };
    let mut state = load_state(&path).unwrap_or(CheckState {
        checked_at: 0,
        latest_version: version.to_string(),
        skipped_version: None,
    });
    state.skipped_version = Some(version.to_string());
    save_state(&path, &state);
    true
}

pub(crate) enum FetchLatest {
    Found(Version),
    /// GitHub responded with a valid release list, but no release on the page
    /// had the artifacts required for this channel and target.
    NoneInstallable,
    /// Network, HTTP, or JSON decoding failure.
    Failed,
}

impl FetchLatest {
    fn found(self) -> Option<Version> {
        match self {
            Self::Found(version) => Some(version),
            Self::NoneInstallable | Self::Failed => None,
        }
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    prerelease: bool,
    draft: bool,
    #[serde(default)]
    assets: Vec<ReleaseAsset>,
}

#[derive(Deserialize)]
struct ReleaseAsset {
    name: String,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    size: Option<u64>,
}

impl ReleaseAsset {
    fn is_uploaded(&self) -> bool {
        self.state
            .as_deref()
            .is_none_or(|state| state == "uploaded")
            && self.size.is_none_or(|size| size > 0)
    }
}

async fn fetch_releases() -> Option<Vec<Release>> {
    let client = reqwest::Client::builder()
        .user_agent(user_agent())
        .timeout(FETCH_TIMEOUT)
        .build()
        .ok()?;
    let body = client
        .get(releases_api_url())
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .text()
        .await
        .ok()?;
    serde_json::from_str(&body).ok()
}

pub(crate) async fn fetch_latest(channel: InstallChannel) -> FetchLatest {
    let Some(releases) = fetch_releases().await else {
        return FetchLatest::Failed;
    };
    match latest_cli_version(&releases, channel, &asset_name()) {
        Some(version) => FetchLatest::Found(version),
        None => FetchLatest::NoneInstallable,
    }
}

fn latest_cli_version(
    releases: &[Release],
    channel: InstallChannel,
    target_asset: &str,
) -> Option<Version> {
    releases
        .iter()
        .filter(|r| !r.prerelease && !r.draft && release_installable(r, channel, target_asset))
        .filter_map(|r| r.tag_name.strip_prefix(CLI_TAG_PREFIX))
        .filter_map(|v| Version::parse(v).ok())
        .max()
}

fn release_installable(release: &Release, channel: InstallChannel, target_asset: &str) -> bool {
    let has_asset = |name: &str| {
        release
            .assets
            .iter()
            .any(|asset| asset.name == name && asset.is_uploaded())
    };
    match channel {
        // Install-script, manual GitHub download, and Homebrew all consume the
        // prebuilt archive for this target published alongside `SHA256SUMS`.
        InstallChannel::InstallScript
        | InstallChannel::GithubRelease
        | InstallChannel::Homebrew => has_asset(CHECKSUMS_ASSET) && has_asset(target_asset),
        // `upload_release_artifacts` only runs after `create_manifest`, so an
        // uploaded `SHA256SUMS` proves the multi-arch Docker image was pushed.
        InstallChannel::Docker => has_asset(CHECKSUMS_ASSET),
        // Once a release is published (drafts are omitted by GitHub's public
        // API), Cargo and source builds do not require a prebuilt archive for
        // the host target triple.
        InstallChannel::Cargo | InstallChannel::SourceBuild => true,
    }
}

/// Await the background check and print a reminder if a newer version exists.
pub async fn notify(check: Option<JoinHandle<Option<Version>>>) {
    let Some(handle) = check else {
        return;
    };
    let Ok(Ok(Some(latest))) = tokio::time::timeout(FETCH_TIMEOUT, handle).await else {
        return;
    };
    eprintln!(
        "\n{} {} {}",
        "A new release of s2-cli is available:".yellow(),
        CURRENT_VERSION.cyan(),
        format!("→ {latest}").cyan(),
    );
    // `s2 update` handles every install channel (in-place upgrade, delegating
    // to a package manager, or explaining how), so it is the one hint to give.
    eprintln!("{} {}", "To upgrade, run:".yellow(), "s2 update".cyan());
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_ASSET: &str = "s2-aarch64-apple-darwin.zip";

    fn asset(name: &str, state: Option<&str>) -> ReleaseAsset {
        ReleaseAsset {
            name: name.to_string(),
            state: state.map(ToString::to_string),
            size: Some(1024),
        }
    }

    fn release(tag: &str, prerelease: bool, draft: bool, assets: Vec<ReleaseAsset>) -> Release {
        Release {
            tag_name: tag.to_string(),
            prerelease,
            draft,
            assets,
        }
    }

    fn published(tag: &str, assets: Vec<ReleaseAsset>) -> Release {
        release(tag, false, false, assets)
    }

    fn complete_assets() -> Vec<ReleaseAsset> {
        vec![
            asset(CHECKSUMS_ASSET, Some("uploaded")),
            asset(TEST_ASSET, Some("uploaded")),
        ]
    }

    #[test]
    fn picks_latest_released_cli_tag() {
        let releases = [
            published("s2-cli-v0.38.0", complete_assets()),
            published("s2-lite-v0.38.0", complete_assets()),
            release("s2-cli-v0.39.0", true, false, complete_assets()),
            release("s2-cli-v0.39.1", false, true, complete_assets()),
            published("s2-cli-v0.38.2", complete_assets()),
            published("s2-sdk-v0.31.8", complete_assets()),
            published("s2-cli-v0.38.10", complete_assets()),
        ];
        assert_eq!(
            latest_cli_version(&releases, InstallChannel::InstallScript, TEST_ASSET),
            Some(Version::new(0, 38, 10)),
            "highest semver among released s2-cli tags"
        );
        assert_eq!(
            latest_cli_version(
                &[published("s2-sdk-v0.31.8", complete_assets())],
                InstallChannel::InstallScript,
                TEST_ASSET,
            ),
            None
        );
    }

    #[test]
    fn skips_zero_asset_releases_for_artifact_backed_channels() {
        let releases = [
            published("s2-cli-v0.53.1", vec![]),
            published("s2-cli-v0.53.0", vec![]),
            published("s2-cli-v0.52.0", complete_assets()),
        ];

        for channel in [
            InstallChannel::InstallScript,
            InstallChannel::GithubRelease,
            InstallChannel::Homebrew,
            InstallChannel::Docker,
        ] {
            assert_eq!(
                latest_cli_version(&releases, channel, TEST_ASSET),
                Some(Version::new(0, 52, 0)),
                "{channel} should ignore empty releases"
            );
        }

        for channel in [InstallChannel::Cargo, InstallChannel::SourceBuild] {
            assert_eq!(
                latest_cli_version(&releases, channel, TEST_ASSET),
                Some(Version::new(0, 53, 1)),
                "{channel} does not require prebuilt GitHub release archives"
            );
        }
    }

    #[test]
    fn requires_uploaded_checksums_and_matching_target_asset() {
        let linux_asset = "s2-x86_64-unknown-linux-gnu.zip";
        let releases = [
            // Missing macOS target zip.
            published(
                "s2-cli-v0.54.0",
                vec![
                    asset(CHECKSUMS_ASSET, Some("uploaded")),
                    asset(linux_asset, Some("uploaded")),
                ],
            ),
            // Missing SHA256SUMS.
            published("s2-cli-v0.53.2", vec![asset(TEST_ASSET, Some("uploaded"))]),
            // Zero-byte uploaded asset is rejected.
            published(
                "s2-cli-v0.53.1",
                vec![
                    asset(CHECKSUMS_ASSET, Some("uploaded")),
                    ReleaseAsset {
                        name: TEST_ASSET.to_string(),
                        state: Some("uploaded".to_string()),
                        size: Some(0),
                    },
                ],
            ),
            // Aborted upload (`state: "open"`).
            published(
                "s2-cli-v0.53.0",
                vec![
                    asset(CHECKSUMS_ASSET, Some("uploaded")),
                    asset(TEST_ASSET, Some("open")),
                ],
            ),
            // Omitted `state` and `size` are treated as uploaded.
            published(
                "s2-cli-v0.52.0",
                vec![
                    ReleaseAsset {
                        name: CHECKSUMS_ASSET.to_string(),
                        state: None,
                        size: None,
                    },
                    ReleaseAsset {
                        name: TEST_ASSET.to_string(),
                        state: None,
                        size: None,
                    },
                ],
            ),
        ];

        assert_eq!(
            latest_cli_version(&releases, InstallChannel::InstallScript, TEST_ASSET),
            Some(Version::new(0, 52, 0))
        );
        assert_eq!(
            latest_cli_version(&releases, InstallChannel::InstallScript, linux_asset),
            Some(Version::new(0, 54, 0))
        );
        assert_eq!(
            latest_cli_version(&releases, InstallChannel::Docker, TEST_ASSET),
            Some(Version::new(0, 54, 0))
        );
    }

    #[test]
    fn deserializes_github_releases_json_payload() {
        let payload = r#"[
            {
                "id": 103,
                "tag_name": "s2-cli-v0.53.1",
                "prerelease": false,
                "draft": false,
                "body": "empty release",
                "assets": []
            },
            {
                "id": 102,
                "tag_name": "s2-cli-v0.53.0",
                "prerelease": false,
                "draft": false
            },
            {
                "id": 101,
                "tag_name": "s2-cli-v0.52.1",
                "prerelease": false,
                "draft": false,
                "assets": [
                    {"id": 1, "name": "SHA256SUMS", "state": "uploaded", "size": 776},
                    {"id": 2, "name": "s2-aarch64-apple-darwin.zip", "state": "open", "size": 0}
                ]
            },
            {
                "id": 100,
                "tag_name": "s2-cli-v0.52.0",
                "prerelease": false,
                "draft": false,
                "assets": [
                    {"id": 3, "name": "SHA256SUMS", "state": "uploaded", "size": 776},
                    {"id": 4, "name": "s2-aarch64-apple-darwin.zip", "size": 11317936}
                ]
            }
        ]"#;

        let releases: Vec<Release> = serde_json::from_str(payload).unwrap();
        assert_eq!(
            latest_cli_version(&releases, InstallChannel::InstallScript, TEST_ASSET),
            Some(Version::new(0, 52, 0))
        );
        assert_eq!(
            latest_cli_version(&releases, InstallChannel::Cargo, TEST_ASSET),
            Some(Version::new(0, 53, 1))
        );
    }

    #[test]
    fn repo_from_uses_default_when_missing_or_empty() {
        assert_eq!(repo_from(None), "s2-streamstore/s2");
        assert_eq!(repo_from(Some(String::new())), "s2-streamstore/s2");
        assert_eq!(repo_from(Some("example/fork".to_string())), "example/fork");
    }
}
