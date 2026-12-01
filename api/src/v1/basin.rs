use jiff::Timestamp;
use s2_common::{
    self,
    basin::{BasinName, BasinNamePrefix, BasinNameStartAfter},
    location::LocationName,
};
use serde::{Deserialize, Serialize};

use super::config::BasinConfig;

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::IntoParams))]
#[cfg_attr(feature = "utoipa", into_params(parameter_in = Query))]
pub struct ListBasinsRequest {
    /// Filter to basins whose names begin with this prefix.
    #[cfg_attr(feature = "utoipa", param(value_type = String, max_length = 48, pattern = "^([a-z0-9][a-z0-9-]*)?$", default = "", required = false))]
    pub prefix: Option<BasinNamePrefix>,
    /// Filter to basins whose names lexicographically start after this string (in UTF-8 byte order).
    #[cfg_attr(feature = "utoipa", param(value_type = String, max_length = 48, pattern = "^([a-z0-9][a-z0-9-]*)?$", default = "", required = false))]
    pub start_after: Option<BasinNameStartAfter>,
    /// Number of results, up to a maximum of 1000.
    #[cfg_attr(feature = "utoipa", param(value_type = usize, maximum = 1000, default = 1000, required = false))]
    pub limit: Option<usize>,
}

super::impl_list_request_conversions!(ListBasinsRequest, BasinNamePrefix, BasinNameStartAfter);

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct ListBasinsResponse {
    /// Matching basins, ordered by name in ascending UTF-8 byte order.
    #[cfg_attr(feature = "utoipa", schema(max_items = 1000))]
    pub basins: Vec<BasinInfo>,
    /// Indicates that there are more basins that match the criteria.
    pub has_more: bool,
}

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct BasinInfo {
    /// Basin name.
    pub name: BasinName,
    /// Basin location.
    pub location: Option<LocationName>,
    /// Creation time in RFC 3339 format.
    #[cfg_attr(feature = "utoipa", schema(value_type = String, format = DateTime))]
    pub created_at: Timestamp,
    /// Deletion time in RFC 3339 format, if the basin is being deleted.
    #[serde(default)]
    #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>, format = DateTime))]
    pub deleted_at: Option<Timestamp>,
    /// Deprecated basin state inferred from `deleted_at`.
    #[cfg_attr(feature = "utoipa", schema(ignore))]
    pub state: BasinState,
}

impl From<s2_common::basin::BasinInfo> for BasinInfo {
    fn from(value: s2_common::basin::BasinInfo) -> Self {
        let s2_common::basin::BasinInfo {
            name,
            location,
            created_at,
            deleted_at,
        } = value;

        Self {
            name,
            location,
            created_at,
            deleted_at,
            state: basin_state_for_deleted_at(deleted_at.as_ref()),
        }
    }
}

fn basin_state_for_deleted_at(deleted_at: Option<&Timestamp>) -> BasinState {
    if deleted_at.is_some() {
        BasinState::Deleting
    } else {
        BasinState::Active
    }
}

#[derive(Deserialize)]
struct BasinInfoSerde {
    name: BasinName,
    location: Option<LocationName>,
    created_at: Timestamp,
    #[serde(default)]
    deleted_at: Option<Timestamp>,
}

impl<'de> Deserialize<'de> for BasinInfo {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let BasinInfoSerde {
            name,
            location,
            created_at,
            deleted_at,
        } = BasinInfoSerde::deserialize(deserializer)?;

        let state = basin_state_for_deleted_at(deleted_at.as_ref());

        Ok(Self {
            name,
            location,
            created_at,
            deleted_at,
            state,
        })
    }
}

#[rustfmt::skip]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[serde(rename_all = "kebab-case")]
pub enum BasinState {
    /// Basin is active.
    Active,
    /// Basin is being deleted.
    Deleting,
}

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct EnsureBasinRequest {
    /// Basin configuration.
    pub config: Option<BasinConfig>,
    /// Basin location.
    /// If omitted when creating, uses the default location for the account.
    /// This cannot be changed.
    pub location: Option<LocationName>,
}

#[rustfmt::skip]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateBasinRequest {
    /// Basin name which must be globally unique.
    /// It can be between 8 and 48 bytes in length, and comprise lowercase letters, numbers and hyphens.
    /// It cannot begin or end with a hyphen.
    pub basin: BasinName,
    /// Basin configuration.
    pub config: Option<BasinConfig>,
    /// Basin location.
    /// If omitted when creating, uses the default location for the account.
    pub location: Option<LocationName>,
}
