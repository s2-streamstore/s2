use compact_str::CompactString;

use super::{ValidationError, strings::impl_validated_str};
use crate::caps;

/// Customer-chosen name identifying a basin export (`/v1/basins/{basin}/exports/{name}`).
///
/// Must be between 1 and 64 ASCII bytes and contain only ASCII letters, digits, hyphens, and
/// underscores.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(
    feature = "rkyv",
    derive(rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)
)]
pub struct ExportName(CompactString);

impl ExportName {
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    fn validate_str(name: &str) -> Result<(), ValidationError> {
        if name.is_empty() {
            return Err("export name must not be empty".into());
        }

        if name.len() > caps::MAX_EXPORT_NAME_LEN {
            return Err(format!(
                "export name must not exceed {} bytes in length",
                caps::MAX_EXPORT_NAME_LEN
            )
            .into());
        }

        if !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(
                "export name must comprise ASCII letters, numbers, hyphens, and underscores".into(),
            );
        }

        Ok(())
    }
}

impl_validated_str!(ExportName);

#[cfg(feature = "utoipa")]
impl utoipa::PartialSchema for ExportName {
    fn schema() -> utoipa::openapi::RefOr<utoipa::openapi::schema::Schema> {
        utoipa::openapi::Object::builder()
            .schema_type(utoipa::openapi::Type::String)
            .min_length(Some(1))
            .max_length(Some(caps::MAX_EXPORT_NAME_LEN))
            .into()
    }
}

#[cfg(feature = "utoipa")]
impl utoipa::ToSchema for ExportName {}

#[cfg(test)]
mod test {
    use rstest::rstest;

    use super::ExportName;

    #[rstest]
    #[case::single_char("a".to_owned())]
    #[case::alnum_hyphen_underscore("Prod_Archive-01".to_owned())]
    #[case::max_len("a".repeat(crate::caps::MAX_EXPORT_NAME_LEN))]
    fn validate_name_ok(#[case] name: String) {
        assert_eq!(name.parse::<ExportName>().as_deref(), Ok(name.as_str()));
    }

    #[rstest]
    #[case::empty("".to_owned())]
    #[case::too_long("a".repeat(crate::caps::MAX_EXPORT_NAME_LEN + 1))]
    #[case::colon("export:1".to_owned())]
    #[case::dot("export.1".to_owned())]
    #[case::slash("export/1".to_owned())]
    #[case::space("my export".to_owned())]
    #[case::multibyte("éxport".to_owned())]
    #[case::nul("a\0b".to_owned())]
    fn validate_name_err(#[case] name: String) {
        name.parse::<ExportName>()
            .expect_err("expected validation error");
    }

    #[test]
    fn string_conversions_and_serde_roundtrip() {
        let from_str = ExportName::try_from("analytics_1").unwrap();
        let from_string = ExportName::try_from("analytics_1".to_owned()).unwrap();
        assert_eq!(from_str, from_string);
        assert_eq!(from_str.as_str(), "analytics_1");
        assert_eq!(String::from(from_string), "analytics_1");

        let json = serde_json::to_string(&from_str).unwrap();
        assert_eq!(json, r#""analytics_1""#);
        let decoded: ExportName = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, from_str);
        assert!(serde_json::from_str::<ExportName>(r#""""#).is_err());
    }
}
