pub use s2_lite::server::LiteArgs;

use crate::error::CliError;

pub async fn run(mut args: LiteArgs) -> Result<(), CliError> {
    let result = match args.command.take() {
        Some(s2_lite::server::LiteCommand::Import(import)) => {
            s2_lite::server::import(args, import).await
        }
        None => s2_lite::server::run(args).await,
    };
    result.map_err(|e| CliError::LiteServer(e.to_string()))
}
