//! Types relevant to [`S2`](crate::S2), [`S2Basin`](crate::S2Basin), and
//! [`S2Stream`](crate::S2Stream).

mod access;
mod config;
mod metrics;
mod network_policy;
mod records;
mod resources;
#[cfg(test)]
mod tests;
mod timing;

/// Contiguous byte buffer.
pub use bytes::Bytes;
/// Wall-clock UTC timestamp.
pub use jiff::Timestamp;
/// Rustls root certificate store for [`TlsConfig::with_root_cert_store`].
pub use rustls::RootCertStore;
/// Rustls cryptographic provider for [`TlsConfig::with_crypto_provider`].
pub use rustls::crypto::CryptoProvider;
/// Rustls DER-encoded X.509 certificate for populating a [`RootCertStore`].
pub use rustls::pki_types::CertificateDer;
#[doc(hidden)]
#[cfg(feature = "_hidden")]
pub use s2_api::v1::export as export_api;
/// Access token ID.
///
/// **Note:** It must be unique to the account, between 1 and 96 bytes in length, must not be
/// `"."` or `".."`, and must not contain NUL bytes.
pub use s2_common::access::AccessTokenId;
/// Basin name.
///
/// **Note:** It must be globally unique and between 8 and 48 bytes in length. It can only
/// comprise lowercase letters, numbers, and hyphens. It cannot begin or end with a hyphen.
pub use s2_common::basin::BasinName;
#[doc(hidden)]
#[cfg(feature = "_hidden")]
pub use s2_common::export::ExportName;
/// Location name.
///
/// **Note:** It must be between 1 and 64 characters in length and can only comprise ASCII
/// letters, numbers, colons, hyphens, and periods.
pub use s2_common::location::LocationName;
/// IP network in CIDR notation, e.g. `203.0.113.0/24`. Host bits must be zero.
pub use s2_common::network_policy::Cidr;
/// Random suffix distinguishing successive network policies created under the same slug.
pub use s2_common::network_policy::NetworkPolicyNonce;
/// Full network policy reference, `<slug>.<nonce>`, which access tokens are bound to.
pub use s2_common::network_policy::NetworkPolicyRef;
/// Network policy slug or full reference, used when getting or deleting a policy or binding an
/// access token.
pub use s2_common::network_policy::NetworkPolicySelector;
/// Network policy slug.
///
/// **Note:** It must be unique to the account and between 1 and 96 bytes in length, and can
/// only comprise ASCII letters, numbers, hyphens, and underscores.
pub use s2_common::network_policy::NetworkPolicySlug;
/// AWS VPC endpoint ID, e.g. `vpce-0a1b2c3d4e5f67890`.
pub use s2_common::network_policy::VpcEndpointId;
/// Stream name.
///
/// **Note:** It must be unique to the basin, between 1 and 253 bytes in length, must not be
/// `"."` or `".."`, and must not contain NUL bytes.
pub use s2_common::stream::StreamName;

pub use self::{
    access::*, config::*, metrics::*, network_policy::*, records::*, resources::*, timing::*,
};
pub(crate) use self::{
    config::AccessToken,
    timing::{AppendTimer, OnReadCallback, invoke_on_read},
};
use crate::error::ValidationError;

/// Run a user callback and isolate both unwinding panics and panic payloads whose `Drop` itself
/// panics (`T11`, `A10`, `R11`). Returns `true` if the callback panicked.
pub(crate) fn run_callback_isolated(f: impl FnOnce()) -> bool {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(()) => false,
        Err(payload) => {
            if let Err(nested) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(payload)))
            {
                std::mem::forget(nested);
            }
            true
        }
    }
}

/// Record count and metered byte limits for a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BatchLimits {
    /// Maximum number of records.
    pub records: usize,
    /// Maximum metered bytes.
    pub bytes: usize,
}

impl BatchLimits {
    /// Maximum record batch limits (`1000` records, `1 MiB` metered bytes).
    ///
    /// `MAX.bytes` (`1 MiB`) is also the maximum metered size of a single record.
    pub const MAX: Self = Self {
        records: s2_common::caps::RECORD_BATCH_MAX.count,
        bytes: s2_common::caps::RECORD_BATCH_MAX.bytes,
    };

    /// Minimum valid record batch limits (`1` record, `8` metered bytes).
    ///
    /// `MIN.bytes` (`8`) is also the minimum metered size of a single record.
    pub const MIN: Self = Self {
        records: 1,
        bytes: 8,
    };
}

pub(crate) const RFC3339_MIN: Timestamp = Timestamp::constant(-62_167_219_200, 0);

macro_rules! impl_open_string_enum_traits {
    ($ty:ty) => {
        impl PartialEq for $ty {
            fn eq(&self, other: &Self) -> bool {
                self.as_str() == other.as_str()
            }
        }

        impl Eq for $ty {}

        impl PartialOrd for $ty {
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        impl Ord for $ty {
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                self.as_str().cmp(other.as_str())
            }
        }

        impl std::hash::Hash for $ty {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                self.as_str().hash(state);
            }
        }

        impl AsRef<str> for $ty {
            fn as_ref(&self) -> &str {
                self.as_str()
            }
        }

        impl std::fmt::Display for $ty {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl From<&str> for $ty {
            fn from(value: &str) -> Self {
                Self::from_known_str(value).unwrap_or_else(|| Self::Unknown(value.to_owned()))
            }
        }

        impl From<String> for $ty {
            fn from(value: String) -> Self {
                Self::from_known_str(&value).unwrap_or(Self::Unknown(value))
            }
        }

        impl std::str::FromStr for $ty {
            type Err = std::convert::Infallible;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Ok(Self::from(s))
            }
        }
    };
}
pub(crate) use impl_open_string_enum_traits;

pub(crate) fn validate_rfc3339_timestamp(ts: Timestamp) -> Result<Timestamp, ValidationError> {
    if ts < RFC3339_MIN {
        return Err(ValidationError::new(format!(
            "timestamp ({ts}) year must be between 0000 and 9999 for RFC 3339"
        )));
    }
    Ok(ts)
}

pub(crate) fn timestamp_from_epoch_secs(secs: u32) -> Timestamp {
    Timestamp::from_second(i64::from(secs)).expect("u32 Unix epoch seconds fits in Timestamp")
}

pub(crate) fn validate_metrics_timestamp(
    ts: Timestamp,
    field: &str,
) -> Result<u32, ValidationError> {
    let err = || {
        ValidationError::new(format!(
            "{field} ({ts}) must be between 0 and {} Unix epoch seconds",
            u32::MAX
        ))
    };
    if ts < Timestamp::UNIX_EPOCH {
        return Err(err());
    }
    u32::try_from(ts.as_second()).map_err(|_| err())
}

pub(crate) fn validate_list_filters<P, S>(
    prefix: &str,
    start_after: &str,
) -> Result<(), ValidationError>
where
    P: std::str::FromStr<Err = ValidationError>,
    S: std::str::FromStr<Err = ValidationError>,
{
    if !prefix.is_empty() {
        prefix.parse::<P>()?;
    }
    if !start_after.is_empty() {
        start_after.parse::<S>()?;
    }
    Ok(())
}

pub(crate) fn request_token() -> String {
    format!("{:032x}", rand::random::<u128>())
}
