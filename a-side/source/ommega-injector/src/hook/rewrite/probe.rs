use std::fmt::Write as _;
use std::time::Instant;

use super::*;
use crate::android::hardware::security::keymint::KeyParameter::KeyParameter;
use crate::android::hardware::security::keymint::KeyParameterValue::KeyParameterValue;

const MAX_LOG_PARAMS: usize = 96;
const MAX_VALUE_CHARS: usize = 96;
const ALIAS_HEAD_CHARS: usize = 40;
const ALIAS_TAIL_CHARS: usize = 16;

pub(super) struct TransactionTrace<'a> {
    pub(super) frame_id: u64,
    pub(super) caller: &'a CallerInfo,
    pub(super) interface: &'static str,
    pub(super) code: u32,
    pub(super) flags: u32,
    pub(super) data_size: usize,
    pub(super) offsets_size: usize,
}

fn stable_hash(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn escaped_chars<I>(chars: I) -> String
where
    I: Iterator<Item = char>,
{
    chars.flat_map(char::escape_default).collect()
}

fn alias_fields(alias: Option<&str>, prefix: &str) -> String {
    let Some(alias) = alias else {
        return format!("{prefix}=none");
    };
    let chars = alias.chars().count();
    let head = escaped_chars(alias.chars().take(ALIAS_HEAD_CHARS));
    let tail = if chars > ALIAS_HEAD_CHARS + ALIAS_TAIL_CHARS {
        let mut tail: Vec<char> = alias.chars().rev().take(ALIAS_TAIL_CHARS).collect();
        tail.reverse();
        format!("{}_tail=\"{}\" ", prefix, escaped_chars(tail.into_iter()))
    } else {
        String::new()
    };
    format!(
        "{prefix}_bytes={} {prefix}_chars={} {prefix}_u16={} {prefix}_hash={:016x} \
         {prefix}_head=\"{}\" {tail}",
        alias.len(),
        chars,
        alias.encode_utf16().count(),
        stable_hash(alias.as_bytes()),
        head,
    )
}

fn blob_fields(label: &str, bytes: &[u8]) -> String {
    format!(
        "{label}_bytes={} {label}_hash={:016x}",
        bytes.len(),
        stable_hash(bytes)
    )
}

fn optional_blob_fields(label: &str, bytes: Option<&[u8]>) -> String {
    match bytes {
        Some(bytes) => blob_fields(label, bytes),
        None => format!("{label}=none"),
    }
}

fn key_detail(key: &KeyDescriptor) -> String {
    let alias = alias_fields(key.alias.as_deref(), "alias");
    let blob = optional_blob_fields("blob", key.blob.as_deref());
    format!(
        "domain={:?} nspace={} {alias} {blob}",
        key.domain, key.nspace
    )
}

fn optional_key_detail(label: &str, key: Option<&KeyDescriptor>) -> String {
    match key {
        Some(key) => format!("{label}=[{}]", key_detail(key)),
        None => format!("{label}=none"),
    }
}

fn parameter_value_detail(value: &KeyParameterValue) -> String {
    match value {
        KeyParameterValue::Blob(bytes) => {
            format!(
                "blob(bytes={},hash={:016x})",
                bytes.len(),
                stable_hash(bytes)
            )
        }
        other => {
            let mut text = format!("{other:?}");
            if text.chars().count() > MAX_VALUE_CHARS {
                text = text.chars().take(MAX_VALUE_CHARS).collect::<String>();
                text.push_str("...");
            }
            text
        }
    }
}

fn params_detail(params: &[KeyParameter]) -> String {
    let mut out = format!("params={} tags=[", params.len());
    for (index, param) in params.iter().take(MAX_LOG_PARAMS).enumerate() {
        if index != 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{}:{}",
            param.tag.0,
            parameter_value_detail(&param.value)
        );
    }
    if params.len() > MAX_LOG_PARAMS {
        let _ = write!(out, ",+{}", params.len() - MAX_LOG_PARAMS);
    }
    out.push(']');
    out
}

fn service_request_detail(request: &ParsedServiceRequest) -> String {
    match request {
        ParsedServiceRequest::GetSecurityLevel { security_level } => {
            format!("security_level={security_level:?}")
        }
        ParsedServiceRequest::GetKeyEntry { key } => format!("key=[{}]", key_detail(key)),
        ParsedServiceRequest::UpdateSubcomponent {
            key,
            public_cert,
            certificate_chain,
        } => format!(
            "key=[{}] {} {}",
            key_detail(key),
            optional_blob_fields("public_cert", public_cert.as_deref()),
            optional_blob_fields("certificate_chain", certificate_chain.as_deref()),
        ),
        ParsedServiceRequest::ListEntries { domain, nspace } => {
            format!("domain={domain:?} nspace={nspace}")
        }
        ParsedServiceRequest::DeleteKey { key } => format!("key=[{}]", key_detail(key)),
        ParsedServiceRequest::Grant {
            key,
            grantee_uid,
            access_vector,
        } => format!(
            "key=[{}] grantee_uid={grantee_uid} access_vector={access_vector}",
            key_detail(key),
        ),
        ParsedServiceRequest::Ungrant { key, grantee_uid } => {
            format!("key=[{}] grantee_uid={grantee_uid}", key_detail(key))
        }
        ParsedServiceRequest::GetNumberOfEntries { domain, nspace } => {
            format!("domain={domain:?} nspace={nspace}")
        }
        ParsedServiceRequest::ListEntriesBatched {
            domain,
            nspace,
            starting_past_alias,
        } => format!(
            "domain={domain:?} nspace={nspace} {}",
            alias_fields(starting_past_alias.as_deref(), "start_past_alias"),
        ),
        ParsedServiceRequest::GetSupplementaryAttestationInfo { tag } => {
            format!("tag={}", tag.0)
        }
    }
}

fn security_level_request_detail(request: &ParsedSecurityLevelRequest) -> String {
    match request {
        ParsedSecurityLevelRequest::CreateOperation {
            key,
            operation_parameters,
            forced,
        } => format!(
            "key=[{}] forced={forced} {}",
            key_detail(key),
            params_detail(operation_parameters),
        ),
        ParsedSecurityLevelRequest::GenerateKey {
            key,
            attestation_key,
            params,
            flags,
            entropy,
        } => format!(
            "key=[{}] {} flags={flags} {} {}",
            key_detail(key),
            optional_key_detail("attestation_key", attestation_key.as_ref()),
            params_detail(params),
            blob_fields("entropy", entropy),
        ),
        ParsedSecurityLevelRequest::ImportKey {
            key,
            attestation_key,
            params,
            flags,
            key_data,
        } => format!(
            "key=[{}] {} flags={flags} {} {}",
            key_detail(key),
            optional_key_detail("attestation_key", attestation_key.as_ref()),
            params_detail(params),
            blob_fields("key_data", key_data),
        ),
        ParsedSecurityLevelRequest::ImportWrappedKey {
            key,
            wrapping_key,
            masking_key,
            params,
            authenticators,
        } => format!(
            "key=[{}] wrapping_key=[{}] {} authenticators={} {}",
            key_detail(key),
            key_detail(wrapping_key),
            optional_blob_fields("masking_key", masking_key.as_deref()),
            authenticators.len(),
            params_detail(params),
        ),
        ParsedSecurityLevelRequest::ConvertStorageKeyToEphemeral { storage_key } => {
            format!("storage_key=[{}]", key_detail(storage_key))
        }
        ParsedSecurityLevelRequest::DeleteKey { key } => format!("key=[{}]", key_detail(key)),
    }
}

fn operation_request_detail(request: &ParsedOperationRequest) -> String {
    match request {
        ParsedOperationRequest::UpdateAad { aad_input } => blob_fields("aad_input", aad_input),
        ParsedOperationRequest::Update { input } => blob_fields("input", input),
        ParsedOperationRequest::Finish { input, signature } => format!(
            "{} {}",
            optional_blob_fields("input", input.as_deref()),
            optional_blob_fields("signature", signature.as_deref()),
        ),
        ParsedOperationRequest::Abort => "abort".to_string(),
    }
}

pub(super) fn log_service_request(
    trace: &TransactionTrace<'_>,
    request: &ParsedServiceRequest,
    packages: &[String],
    route: RouteTarget,
) {
    info!(
        "event=probe_req frame={} kind=service method={:?} uid={} pid={} sid={:?} \
         packages={packages:?} route={route:?} code=0x{:x} flags=0x{:x} \
         parcel_data_size={} parcel_offsets_size={} detail=\"{}\"",
        trace.frame_id,
        request.method(),
        trace.caller.uid,
        trace.caller.pid,
        trace.caller.sid,
        trace.code,
        trace.flags,
        trace.data_size,
        trace.offsets_size,
        service_request_detail(request),
    );
}

pub(super) fn log_security_level_request(
    trace: &TransactionTrace<'_>,
    request: &ParsedSecurityLevelRequest,
    packages: &[String],
    route: RouteTarget,
    security_level: crate::android::hardware::security::keymint::SecurityLevel::SecurityLevel,
) {
    info!(
        "event=probe_req frame={} kind=security-level method={:?} uid={} pid={} sid={:?} \
         packages={packages:?} route={route:?} security_level={security_level:?} code=0x{:x} \
         flags=0x{:x} parcel_data_size={} parcel_offsets_size={} \
         detail=\"{}\"",
        trace.frame_id,
        request.method(),
        trace.caller.uid,
        trace.caller.pid,
        trace.caller.sid,
        trace.code,
        trace.flags,
        trace.data_size,
        trace.offsets_size,
        security_level_request_detail(request),
    );
}

pub(super) fn log_operation_request(
    trace: &TransactionTrace<'_>,
    request: &ParsedOperationRequest,
    route: RouteTarget,
) {
    info!(
        "event=probe_req frame={} kind=operation method={:?} uid={} pid={} sid={:?} \
         route={route:?} code=0x{:x} flags=0x{:x} parcel_data_size={} \
         parcel_offsets_size={} detail=\"{}\"",
        trace.frame_id,
        request.method(),
        trace.caller.uid,
        trace.caller.pid,
        trace.caller.sid,
        trace.code,
        trace.flags,
        trace.data_size,
        trace.offsets_size,
        operation_request_detail(request),
    );
}

pub(super) fn log_transaction_failure(
    trace: &TransactionTrace<'_>,
    stage: &str,
    error: &anyhow::Error,
) {
    info!(
        "event=probe_req_fail frame={} stage={stage} interface={} uid={} pid={} \
         sid={:?} code=0x{:x} flags=0x{:x} parcel_data_size={} \
         parcel_offsets_size={} error=\"{error:#}\"",
        trace.frame_id,
        trace.interface,
        trace.caller.uid,
        trace.caller.pid,
        trace.caller.sid,
        trace.code,
        trace.flags,
        trace.data_size,
        trace.offsets_size,
    );
}

unsafe fn reply_status_detail(tr: &binder_transaction_data) -> String {
    let (data, data_size, offsets, offsets_size) = transaction_parts(tr);
    if tr.flags & crate::hook::binder::TF_STATUS_CODE != 0 {
        if data_size >= std::mem::size_of::<i32>() {
            let code = std::ptr::read_unaligned(data as *const i32);
            return format!("binder_status={code}");
        }
        return "binder_status=short".to_string();
    }
    if data_size == 0 {
        return "empty".to_string();
    }
    match parcel::parse_reply_status(data, data_size, offsets, offsets_size) {
        Ok(status) if status.is_ok() => "ok".to_string(),
        Ok(status) => format!(
            "exception={:?} service_error={} detail=\"{}\"",
            status.exception_code(),
            status.service_specific_error(),
            status,
        ),
        Err(error) => format!("unparsed=\"{error:#}\""),
    }
}

pub(super) fn log_reply(
    frame_id: u64,
    pending: &PendingCall,
    started: Instant,
    outcome: &str,
    tr: &binder_transaction_data,
    host_reply_data_size: usize,
    host_reply_offsets_size: usize,
) {
    let (kind, method, uid, pid, route) = match pending {
        PendingCall::Service(call) | PendingCall::PrecomputedService(call, _) => (
            "service",
            format!("{:?}", call.request.method()),
            call.caller.uid,
            call.caller.pid,
            Some(call.route),
        ),
        PendingCall::SecurityLevel(call) | PendingCall::PrecomputedSecurityLevel(call, _) => (
            "security-level",
            format!("{:?}", call.request.method()),
            call.caller.uid,
            call.caller.pid,
            Some(call.route),
        ),
        PendingCall::Operation(call) => (
            "operation",
            format!("{:?}", call.request.method()),
            call.caller.uid,
            call.caller.pid,
            lookup_operation_target(call.target).map(|target| target.route),
        ),
        _ => return,
    };
    let status = unsafe { reply_status_detail(tr) };
    info!(
        "event=probe_rsp frame={frame_id} kind={kind} method={method} route={route:?} \
         outcome={outcome} uid={uid} pid={pid} elapsed_us={} host_reply_data_size={} \
         host_reply_offsets_size={} reply_data_size={} reply_offsets_size={} reply_flags=0x{:x} \
         status=\"{status}\"",
        started.elapsed().as_micros(),
        host_reply_data_size,
        host_reply_offsets_size,
        tr.data_size,
        tr.offsets_size,
        tr.flags,
    );
}
