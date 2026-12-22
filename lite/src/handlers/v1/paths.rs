pub mod basins {
    pub const TAG: &str = "basins";
    pub const DESCRIPTION: &str = "Manage basins";

    pub const LIST: &str = "/basins";
    pub const CREATE: &str = "/basins";
    pub const ENSURE: &str = "/basins/{basin}";
    pub const DELETE: &str = "/basins/{basin}";
    pub const GET_CONFIG: &str = "/basins/{basin}";
    pub const RECONFIGURE: &str = "/basins/{basin}";
}

pub mod exports {
    pub const TAG: &str = "exports";
    pub const DESCRIPTION: &str = "Export basins to object storage";

    pub const SETUP: &str = "/basins/{basin}/export/setup";
    pub const LIST: &str = "/basins/{basin}/exports";
    pub const GET: &str = "/basins/{basin}/exports/{name}";
    pub const CONFIGURE: &str = "/basins/{basin}/exports/{name}";
    pub const DISABLE: &str = "/basins/{basin}/exports/{name}";
}

pub mod metrics {
    pub const TAG: &str = "metrics";
    pub const DESCRIPTION: &str = "Usage metrics and data.";

    pub const ACCOUNT: &str = "/metrics";
    pub const BASIN: &str = "/metrics/{basin}";
    pub const STREAM: &str = "/metrics/{basin}/{stream}";
}

pub mod access_tokens {
    pub const TAG: &str = "access-tokens";
    pub const DESCRIPTION: &str = "Manage access tokens";

    pub const LIST: &str = "/access-tokens";
    pub const ISSUE: &str = "/access-tokens";
    pub const REVOKE: &str = "/access-tokens/{id}";
}

pub mod network_policies {
    pub const TAG: &str = "network-policies";
    pub const DESCRIPTION: &str = "Manage network policies";

    pub const LIST: &str = "/network-policies";
    pub const CREATE: &str = "/network-policies";
    pub const GET: &str = "/network-policies/{id}";
    pub const DELETE: &str = "/network-policies/{id}";
}

pub mod locations {
    pub const TAG: &str = "locations";
    pub const DESCRIPTION: &str = "Manage locations";

    pub const LIST: &str = "/locations";
    pub const DEFAULT: &str = "/locations/default";
}

pub mod streams {
    pub const TAG: &str = "streams";
    pub const DESCRIPTION: &str = "Manage streams";

    pub const LIST: &str = "/streams";
    pub const CREATE: &str = "/streams";
    pub const ENSURE: &str = "/streams/{stream}";
    pub const DELETE: &str = "/streams/{stream}";
    pub const GET_CONFIG: &str = "/streams/{stream}";
    pub const RECONFIGURE: &str = "/streams/{stream}";

    pub mod records {
        pub const TAG: &str = "records";
        pub const DESCRIPTION: &str = "Manage records";

        pub const CHECK_TAIL: &str = "/streams/{stream}/records/tail";
        pub const READ: &str = "/streams/{stream}/records";
        pub const APPEND: &str = "/streams/{stream}/records";
    }
}

pub mod cloud_endpoints {
    pub const ACCOUNT: &str = "https://a.s2.dev/v1";
    pub const BASIN: &str = "https://{basin}.b.s2.dev/v1";
}
