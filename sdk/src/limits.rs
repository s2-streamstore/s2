use crate::{
    error::{AppendError, ErrorContext, ValidationError},
    types::BatchLimits,
};

pub(crate) const ONE_MIB: usize = 1024 * 1024;

pub(crate) fn validate_max_batch_bytes(max_batch_bytes: usize) -> Result<(), ValidationError> {
    if max_batch_bytes < BatchLimits::MIN.bytes {
        return Err(ValidationError::new(format!(
            "max_batch_bytes ({max_batch_bytes}) must be at least {}",
            BatchLimits::MIN.bytes
        )));
    }
    if max_batch_bytes > BatchLimits::MAX.bytes {
        return Err(ValidationError::new(format!(
            "max_batch_bytes ({max_batch_bytes}) must not exceed {}",
            BatchLimits::MAX.bytes
        )));
    }
    Ok(())
}

pub(crate) fn validate_max_batch_records(max_batch_records: usize) -> Result<(), ValidationError> {
    if max_batch_records < BatchLimits::MIN.records {
        return Err(ValidationError::new(format!(
            "max_batch_records ({max_batch_records}) must be at least {}",
            BatchLimits::MIN.records
        )));
    }
    if max_batch_records > BatchLimits::MAX.records {
        return Err(ValidationError::new(format!(
            "max_batch_records ({max_batch_records}) must not exceed {}",
            BatchLimits::MAX.records
        )));
    }
    Ok(())
}

pub(crate) fn validate_record_size(
    metered_bytes: usize,
    max_batch_bytes: usize,
) -> Result<(), ValidationError> {
    if metered_bytes > max_batch_bytes {
        return Err(ValidationError::new(format!(
            "record size in metered bytes ({metered_bytes}) exceeds max_batch_bytes ({max_batch_bytes})",
        )));
    }
    Ok(())
}

pub(crate) fn validate_max_unacked_bytes(max_unacked_bytes: usize) -> Result<(), ValidationError> {
    if max_unacked_bytes < ONE_MIB {
        return Err(ValidationError::new(format!(
            "max_unacked_bytes ({max_unacked_bytes}) must be at least {ONE_MIB}"
        )));
    }
    Ok(())
}

pub(crate) fn validate_reserve_bytes(
    bytes: usize,
    max_bytes: usize,
    context: &ErrorContext,
) -> Result<(), AppendError> {
    if bytes < BatchLimits::MIN.bytes {
        return Err(AppendError::Validation(context.format_validation(format!(
            "reserved bytes ({bytes}) must be at least {}",
            BatchLimits::MIN.bytes
        ))));
    }
    if bytes > max_bytes {
        return Err(AppendError::Validation(context.format_validation(format!(
            "reserved bytes ({bytes}) exceeds maximum ({max_bytes})"
        ))));
    }
    Ok(())
}
