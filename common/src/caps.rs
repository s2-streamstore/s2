pub const MIN_BASIN_NAME_LEN: usize = 8;
pub const MAX_BASIN_NAME_LEN: usize = 48;
pub const MAX_EXPORT_NAME_LEN: usize = 64;
pub const MAX_LOCATION_NAME_LEN: usize = 64;

pub const MIN_STREAM_NAME_LEN: usize = 1;
pub const MAX_STREAM_NAME_LEN: usize = 253;
pub const MAX_LEGACY_STREAM_NAME_LEN: usize = 512;

pub const MAX_ACCESS_TOKEN_ID_LEN: usize = 96;

/// Most access tokens a single `token-activity` metrics request may look up.
pub const MAX_TOKEN_ACTIVITY_LOOKUPS: usize = 50;

/// Most basins a single export status request may query.
#[doc(hidden)]
pub const MAX_EXPORT_STATUS_BASINS: usize = 50;

/// Record count and metered byte limits for a single batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BatchLimits {
    /// Number of records.
    pub count: usize,
    /// Metered bytes.
    pub bytes: usize,
}

impl From<BatchLimits> for crate::read_extent::CountOrBytes {
    fn from(limits: BatchLimits) -> Self {
        Self {
            count: limits.count as u64,
            bytes: limits.bytes as u64,
        }
    }
}

/// All record batches in the system are limited to 1000 records.
/// Batches are limited to a collective size of 1 MiB, which is also the maximum size of a single
/// record.
pub const RECORD_BATCH_MAX: BatchLimits = BatchLimits {
    count: 1000,
    bytes: 1024 * 1024,
};

pub const MAX_NETWORK_POLICY_SLUG_LEN: usize = 96;
/// CIDRs across both sets of a CIDR policy, or VPC endpoint IDs of a private network policy.
pub const MAX_NETWORK_POLICY_CIDRS: usize = 32;
pub const MAX_NETWORK_POLICY_VPC_ENDPOINTS: usize = 32;
pub const NETWORK_POLICY_NONCE_LEN: usize = 8;
