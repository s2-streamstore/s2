//! Minimal end-to-end check: create a basin and stream, append a couple of
//! records, read them back.

use s2_sdk::types::{AppendRecord, ReadInput, ReadStart};
use tracing::info;

pub async fn workload() -> turmoil::Result {
    let stream = super::provision_stream().await.map_err(|e| e.to_string())?;
    info!(basin = super::BASIN, stream = super::STREAM, "provisioned");

    let ack = stream
        .append([AppendRecord::new("hello"), AppendRecord::new("turmoil")])
        .await?;
    info!(?ack, "appended records");

    let batch = stream.read(ReadInput::new(ReadStart::SeqNum(0))).await?;
    info!(?batch, "read records");

    Ok(())
}
