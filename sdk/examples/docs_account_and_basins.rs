//! Documentation examples for Account and Basins page.
//!
//! Run with: cargo run -p s2-sdk --example docs_account_and_basins

use s2_sdk::{
    S2,
    types::{
        AccessTokenScope, BasinName, CreateBasinInput, CreateStreamInput, IssueAccessTokenInput,
        ListAccessTokensInput, ListAllStreamsInput, ListBasinsInput, ListStreamsInput,
        OperationGroupPermissions, ReadWritePermissions, ResourceSet, StreamConfig,
    },
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let basin_name: BasinName = std::env::var("S2_BASIN")
        .map_err(|_| "S2_BASIN env var not set")?
        .parse()?;

    let client = S2::from_env()?;

    // ANCHOR: basin-operations
    // List basins
    let basins = client.list_basins(ListBasinsInput::new()).await?;

    // Create a basin
    client
        .create_basin(CreateBasinInput::new("my-events".parse()?))
        .await?;

    // Get configuration
    let config = client.get_basin_config("my-events".parse()?).await?;

    // Delete
    client.delete_basin("my-events".parse()?).await?;
    // ANCHOR_END: basin-operations
    println!("Basins: {:?}, config: {:?}", basins, config);

    let basin = client.basin(basin_name);

    // ANCHOR: stream-operations
    // List streams
    let streams = basin
        .list_streams(ListStreamsInput::new().with_prefix("user-"))
        .await?;

    // Create a stream
    // Optionally, pass `.with_config(StreamConfig::new()...)` to CreateStreamInput.
    basin
        .create_stream(CreateStreamInput::new("user-actions".parse()?))
        .await?;

    // Get configuration
    let config = basin.get_stream_config("user-actions".parse()?).await?;

    // Delete
    basin.delete_stream("user-actions".parse()?).await?;
    // ANCHOR_END: stream-operations
    println!("Streams: {:?}, config: {:?}", streams, config);

    // ANCHOR: access-token-basic
    // List tokens (returns metadata, not the secret)
    let tokens = client
        .list_access_tokens(ListAccessTokensInput::new())
        .await?;

    // Issue a token scoped to streams under "users/1234/"
    let _token = client
        .issue_access_token(
            IssueAccessTokenInput::new(
                "user-1234-rw-token".parse()?,
                AccessTokenScope::from_op_groups(
                    OperationGroupPermissions::new()
                        .with_stream(ReadWritePermissions::read_write()),
                )
                .with_basins(ResourceSet::all())
                .with_streams(ResourceSet::prefix("users/1234/")),
            )
            .with_expires_at("2027-01-01T00:00:00Z".parse()?),
        )
        .await?;

    // Revoke a token
    client
        .revoke_access_token("user-1234-rw-token".parse()?)
        .await?;
    // ANCHOR_END: access-token-basic
    println!("Tokens: {:?}", tokens);

    // ANCHOR: access-token-restricted
    client
        .issue_access_token(IssueAccessTokenInput::new(
            "restricted-token".parse()?,
            AccessTokenScope::from_op_groups(
                OperationGroupPermissions::new().with_stream(ReadWritePermissions::read_only()),
            )
            .with_basins(ResourceSet::Exact("production".parse()?))
            .with_streams(ResourceSet::prefix("logs/")),
        ))
        .await?;
    // ANCHOR_END: access-token-restricted
    client
        .revoke_access_token("restricted-token".parse()?)
        .await?;

    // Pagination examples - not executed by default
    if false {
        // ANCHOR: pagination
        // Iterate through all streams with automatic pagination
        let mut stream = basin.list_all_streams(ListAllStreamsInput::new());
        while let Some(info) = stream.next().await {
            let info = info?;
            println!("{}", info.name);
        }
        // ANCHOR_END: pagination

        // ANCHOR: pagination-filtering
        // List streams with a prefix filter
        let input = ListAllStreamsInput::new().with_prefix("events/");
        let mut stream = basin.list_all_streams(input);
        while let Some(info) = stream.next().await {
            println!("{}", info?.name);
        }
        // ANCHOR_END: pagination-filtering

        // ANCHOR: pagination-deleted
        // Include streams that are being deleted
        let input = ListAllStreamsInput::new().with_include_deleted(true);
        let mut stream = basin.list_all_streams(input);
        while let Some(info) = stream.next().await {
            let info = info?;
            println!("{} {:?}", info.name, info.deleted_at);
        }
        // ANCHOR_END: pagination-deleted

        // ANCHOR: storage-classes
        let locations = client.list_locations().await?;
        let config = StreamConfig::new().with_storage_class("express");
        // ANCHOR_END: storage-classes
        println!("Locations: {:?}, config: {:?}", locations, config);
    }

    Ok(())
}
