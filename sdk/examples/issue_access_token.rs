use s2_sdk::{
    S2,
    types::{
        AccessTokenScope, BasinName, IssueAccessTokenInput, Operation, OperationGroupPermissions,
        ReadWritePermissions, ResourceSet,
    },
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let basin_name: BasinName = std::env::var("S2_BASIN")
        .map_err(|_| "S2_BASIN env var not set")?
        .parse()?;

    let s2 = S2::from_env()?;

    let input = IssueAccessTokenInput::new(
        "ro-token".parse()?,
        AccessTokenScope::from_op_group_perms(
            OperationGroupPermissions::new().with_account(ReadWritePermissions::read_only()),
        )
        .with_ops([Operation::CreateStream])
        .with_streams(ResourceSet::prefix("audit"))
        .with_basins(ResourceSet::Exact(basin_name)),
    );
    let issued_token = s2.issue_access_token(input).await?;
    println!("Issued access token: {issued_token}");

    Ok(())
}
