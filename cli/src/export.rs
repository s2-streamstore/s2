//! Pretty-printing for `s2 basin export` API responses.

use colored::{ColoredString, Colorize};
use s2_sdk::types::export_api::{
    ExportDestination, ExportDestinationState, ExportGenerationInfo, ExportGenerationState,
    ExportInfo, ExportSetupInfo, ListExportsResponse, MaybeKnown,
};

#[derive(Default, Clone, Copy)]
struct GenerationColumnWidths {
    generation: usize,
    state: usize,
    destination_state: usize,
}

impl GenerationColumnWidths {
    fn from_generations<'a>(
        generations: impl IntoIterator<Item = &'a ExportGenerationInfo>,
    ) -> Self {
        let mut widths = Self::default();
        for generation in generations {
            widths.generation = widths
                .generation
                .max(generation.generation.to_string().len());
            widths.state = widths
                .state
                .max(state_label(&generation.state).chars().count());
            widths.destination_state = widths.destination_state.max(
                destination_state_label(&generation.destination_state)
                    .chars()
                    .count(),
            );
        }
        widths
    }
}

fn state_label(state: &MaybeKnown<ExportGenerationState>) -> &str {
    match state {
        MaybeKnown::Known(ExportGenerationState::Pending) => "pending",
        MaybeKnown::Known(ExportGenerationState::Capturing) => "capturing",
        MaybeKnown::Known(ExportGenerationState::Stopping) => "stopping",
        MaybeKnown::Known(ExportGenerationState::Delivered) => "delivered",
        MaybeKnown::Known(ExportGenerationState::Cancelled) => "cancelled",
        MaybeKnown::Known(ExportGenerationState::Abandoned) => "abandoned",
        MaybeKnown::Unknown(other) => other.as_str(),
    }
}

fn style_state(state: &MaybeKnown<ExportGenerationState>) -> ColoredString {
    let label = state_label(state);
    match state {
        MaybeKnown::Known(ExportGenerationState::Capturing) => label.green().bold(),
        MaybeKnown::Known(ExportGenerationState::Delivered) => label.green(),
        MaybeKnown::Known(ExportGenerationState::Pending | ExportGenerationState::Stopping) => {
            label.yellow()
        }
        MaybeKnown::Known(ExportGenerationState::Cancelled) => label.dimmed(),
        MaybeKnown::Known(ExportGenerationState::Abandoned) => label.red().bold(),
        MaybeKnown::Unknown(_) => label.normal(),
    }
}

fn destination_state_label(state: &MaybeKnown<ExportDestinationState>) -> &str {
    match state {
        MaybeKnown::Known(ExportDestinationState::Unchecked) => "unchecked",
        MaybeKnown::Known(ExportDestinationState::Validated) => "validated",
        MaybeKnown::Known(ExportDestinationState::Rejected) => "rejected",
        MaybeKnown::Unknown(other) => other.as_str(),
    }
}

fn style_destination_state(state: &MaybeKnown<ExportDestinationState>) -> ColoredString {
    let label = destination_state_label(state);
    match state {
        MaybeKnown::Known(ExportDestinationState::Validated) => label.green(),
        MaybeKnown::Known(ExportDestinationState::Unchecked) => label.yellow(),
        MaybeKnown::Known(ExportDestinationState::Rejected) => label.red().bold(),
        MaybeKnown::Unknown(_) => label.normal(),
    }
}

fn format_destination_uri(destination: &MaybeKnown<ExportDestination>) -> String {
    match destination {
        MaybeKnown::Known(ExportDestination::AwsS3(s3)) => {
            if s3.prefix.is_empty() {
                format!("s3://{}", s3.bucket)
            } else {
                format!("s3://{}/{}", s3.bucket, s3.prefix)
            }
        }
        MaybeKnown::Unknown(kind) => format!("<{kind}>"),
    }
}

fn pad_right(rendered: ColoredString, plain_width: usize, target_width: usize) -> String {
    let padding = " ".repeat(target_width.saturating_sub(plain_width));
    format!("{rendered}{padding}")
}

fn render_generation_entry(
    generation: &ExportGenerationInfo,
    widths: GenerationColumnWidths,
) -> String {
    let gen_id = generation.generation.to_string();
    let gen_pad = " ".repeat(widths.generation.saturating_sub(gen_id.len()));
    let state = pad_right(
        style_state(&generation.state),
        state_label(&generation.state).chars().count(),
        widths.state,
    );
    let dest_state = pad_right(
        style_destination_state(&generation.destination_state),
        destination_state_label(&generation.destination_state)
            .chars()
            .count(),
        widths.destination_state,
    );
    let uri = format_destination_uri(&generation.destination);

    let mut lines = vec![format!(
        "  gen {gen_id}{gen_pad}  {state}  {dest_state}  {uri}"
    )];
    if let MaybeKnown::Known(ExportDestination::AwsS3(s3)) = &generation.destination {
        lines.push(format!(
            "    role={}  owner={}",
            s3.role_arn, s3.bucket_owner
        ));
    }
    if let Some(rejection) = &generation.rejection {
        lines.push(format!("    {} {rejection}", "rejection:".red()));
    }
    lines.join("\n")
}

fn render_export_with_widths(info: &ExportInfo, widths: GenerationColumnWidths) -> String {
    let mut lines = vec![info.name.as_ref().bold().to_string()];
    if info.generations.is_empty() {
        lines.push(format!("  {}", "(no generations)".dimmed()));
    } else {
        for generation in &info.generations {
            lines.push(render_generation_entry(generation, widths));
        }
    }
    lines.join("\n")
}

/// Renders `s2 basin export setup` output, or `None` if no known destinations are reported.
pub fn render_setup(info: &ExportSetupInfo) -> Option<String> {
    let mut sections = Vec::new();
    if let Some(aws) = &info.aws_s3 {
        sections.push(
            [
                "aws-s3".bold().to_string(),
                format!("  region:         {}", aws.region),
                format!("  aws account id: {}", aws.aws_account_id),
                format!("  external id:    {}", aws.external_id),
            ]
            .join("\n"),
        );
    }
    (!sections.is_empty()).then(|| sections.join("\n\n"))
}

/// Renders `s2 basin export list` output.
pub fn render_list(info: &ListExportsResponse) -> String {
    let widths = GenerationColumnWidths::from_generations(
        info.exports.iter().flat_map(|export| &export.generations),
    );
    let mut blocks: Vec<String> = info
        .exports
        .iter()
        .map(|export| render_export_with_widths(export, widths))
        .collect();
    if info.has_more {
        blocks.push("(more exports available)".dimmed().to_string());
    }
    blocks.join("\n\n")
}

/// Renders `s2 basin export get` output.
pub fn render_export(info: &ExportInfo) -> String {
    let widths = GenerationColumnWidths::from_generations(&info.generations);
    render_export_with_widths(info, widths)
}

/// Renders `s2 basin export configure` output for a single generation.
pub fn render_generation(info: &ExportGenerationInfo) -> String {
    let uri = format_destination_uri(&info.destination);
    let dest_state = style_destination_state(&info.destination_state);
    let mut lines = vec![
        format!("generation:  {}", info.generation),
        format!("state:       {}", style_state(&info.state)),
        format!("destination: {uri} ({dest_state})"),
    ];
    if let MaybeKnown::Known(ExportDestination::AwsS3(s3)) = &info.destination {
        lines.push(format!("role:        {}", s3.role_arn));
        lines.push(format!("owner:       {}", s3.bucket_owner));
    }
    if let Some(rejection) = &info.rejection {
        lines.push(format!("{}   {rejection}", "rejection:".red()));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use s2_sdk::types::export_api::{
        AwsS3ExportDestination, AwsS3ExportRequirements, ExportDestination, ExportDestinationState,
        ExportGenerationInfo, ExportGenerationState, ExportInfo, ExportSetupInfo,
        ListExportsResponse, MaybeKnown,
    };

    use super::*;

    fn s3_dest(bucket: &str, prefix: &str) -> MaybeKnown<ExportDestination> {
        MaybeKnown::Known(ExportDestination::AwsS3(AwsS3ExportDestination {
            bucket: bucket.to_owned(),
            prefix: prefix.to_owned(),
            role_arn: "arn:aws:iam::654654595146:role/s2-export".to_owned(),
            bucket_owner: "654654595146".to_owned(),
        }))
    }

    #[test]
    fn renders_list_with_aligned_columns_rejections_and_unknown_variants() {
        colored::control::set_override(false);

        let response = ListExportsResponse {
            exports: vec![
                ExportInfo {
                    name: "debug-check".parse().unwrap(),
                    generations: vec![
                        ExportGenerationInfo {
                            generation: 1797976769865,
                            destination: s3_dest("my-bucket", "2hop/debug"),
                            state: MaybeKnown::Known(ExportGenerationState::Cancelled),
                            destination_state: MaybeKnown::Known(ExportDestinationState::Rejected),
                            rejection: Some("could not assume role (AccessDenied)".to_owned()),
                        },
                        ExportGenerationInfo {
                            generation: 1797976953634,
                            destination: s3_dest("my-bucket", ""),
                            state: MaybeKnown::Known(ExportGenerationState::Delivered),
                            destination_state: MaybeKnown::Known(ExportDestinationState::Validated),
                            rejection: None,
                        },
                    ],
                },
                ExportInfo {
                    name: "future".parse().unwrap(),
                    generations: vec![ExportGenerationInfo {
                        generation: 42,
                        destination: MaybeKnown::Unknown("gcs".to_owned()),
                        state: MaybeKnown::Unknown("paused".to_owned()),
                        destination_state: MaybeKnown::Unknown("verifying".to_owned()),
                        rejection: None,
                    }],
                },
            ],
            has_more: true,
        };

        let expected = [
            "debug-check",
            "  gen 1797976769865  cancelled  rejected   s3://my-bucket/2hop/debug",
            "    role=arn:aws:iam::654654595146:role/s2-export  owner=654654595146",
            "    rejection: could not assume role (AccessDenied)",
            "  gen 1797976953634  delivered  validated  s3://my-bucket",
            "    role=arn:aws:iam::654654595146:role/s2-export  owner=654654595146",
            "",
            "future",
            "  gen 42             paused     verifying  <gcs>",
            "",
            "(more exports available)",
        ]
        .join("\n");
        assert_eq!(render_list(&response), expected);
    }

    #[test]
    fn renders_setup_and_single_generation() {
        colored::control::set_override(false);

        let setup = ExportSetupInfo {
            aws_s3: Some(AwsS3ExportRequirements {
                region: "us-east-1".to_owned(),
                aws_account_id: "528291116238".to_owned(),
                external_id: "s2a:5148740273991319552".to_owned(),
            }),
        };
        assert_eq!(
            render_setup(&setup).as_deref(),
            Some(
                "aws-s3\n\
                 \x20 region:         us-east-1\n\
                 \x20 aws account id: 528291116238\n\
                 \x20 external id:    s2a:5148740273991319552"
            )
        );
        assert_eq!(render_setup(&ExportSetupInfo { aws_s3: None }), None);

        let generation = ExportGenerationInfo {
            generation: 1797976953634,
            destination: s3_dest("my-bucket", "exports"),
            state: MaybeKnown::Known(ExportGenerationState::Pending),
            destination_state: MaybeKnown::Known(ExportDestinationState::Validated),
            rejection: None,
        };
        assert_eq!(
            render_generation(&generation),
            "generation:  1797976953634\n\
             state:       pending\n\
             destination: s3://my-bucket/exports (validated)\n\
             role:        arn:aws:iam::654654595146:role/s2-export\n\
             owner:       654654595146"
        );
    }
}
