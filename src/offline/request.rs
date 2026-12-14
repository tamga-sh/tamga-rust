//! The activation request (`tor1`): what a device shows as a QR code or writes
//! to a `.req` file and the customer submits on the offline activation page
//! (plan §3.1).
//!
//! The text is `"tor1." + base64url_nopad(payload_json)`. The payload is built
//! from an ordered struct, never a map: member order is part of the wire
//! contract and the server hashes the text exactly as transmitted.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use super::error::OfflineError;

/// Every request text starts with this.
pub const REQUEST_PREFIX: &str = "tor1.";
/// The whole text, prefix included, at most this many bytes, so the page URL
/// fits a QR code at error-correction level M.
pub const MAX_REQUEST_BYTES: usize = 1536;
/// The nonce is this many CSPRNG bytes before encoding.
pub const NONCE_BYTES: usize = 32;

const MAX_FINGERPRINT_BYTES: usize = 255;
const MAX_SDK_BYTES: usize = 64;
const MAX_LABEL_BYTES: usize = 64;
const MAX_MACHINE_TEXT_BYTES: usize = 255;

/// What an offline request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RequestKind {
    /// First activation of this device (or recovery of a lost state).
    Activate,
    /// A fresh bundle for an installed one.
    Renew,
    /// Hand the seat back.
    Deactivate,
}

impl RequestKind {
    /// The wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            RequestKind::Activate => "activate",
            RequestKind::Renew => "renew",
            RequestKind::Deactivate => "deactivate",
        }
    }
}

/// Optional facts about the machine, copied onto the machine the server
/// creates. Unset members are omitted from the request, never sent as `null`.
///
/// `memory` and `disk` are **megabytes**, as on the online API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MachineInfo {
    /// A display name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The host name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// The platform, for example `linux`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    /// CPU core count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cores: Option<i32>,
    /// Memory in megabytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<i64>,
    /// Disk in megabytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disk: Option<i64>,
}

impl MachineInfo {
    fn validate(&self) -> Result<(), OfflineError> {
        for text in [&self.name, &self.hostname, &self.platform]
            .into_iter()
            .flatten()
        {
            check_text(text, MAX_MACHINE_TEXT_BYTES, "machine text member")?;
        }
        if self.cores.is_some_and(|n| n < 0) {
            return Err(OfflineError::InvalidRequest("machine cores is negative"));
        }
        if self.memory.is_some_and(|n| n < 0) {
            return Err(OfflineError::InvalidRequest("machine memory is negative"));
        }
        if self.disk.is_some_and(|n| n < 0) {
            return Err(OfflineError::InvalidRequest("machine disk is negative"));
        }
        Ok(())
    }
}

#[derive(Serialize)]
struct FingerprintMeta {
    scheme: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
}

/// The payload, in wire order. `license_id` and `machine_id` are always present
/// and `null` when unset.
#[derive(Serialize)]
struct Payload<'a> {
    v: u8,
    kind: RequestKind,
    account_id: Uuid,
    product_id: Uuid,
    license_id: Option<Uuid>,
    machine_id: Option<Uuid>,
    fingerprint: &'a str,
    fingerprint_meta: FingerprintMeta,
    machine: &'a MachineInfo,
    nonce: &'a str,
    iat: i64,
    sdk: &'a str,
}

/// Everything [`encode`] needs; the activator fills it in.
pub(crate) struct RequestInputs<'a> {
    pub kind: RequestKind,
    pub account_id: Uuid,
    pub product_id: Uuid,
    pub license_id: Option<Uuid>,
    pub machine_id: Option<Uuid>,
    pub fingerprint: &'a str,
    /// The fingerprint's `metadata.fingerprint` descriptor.
    pub descriptor: &'a serde_json::Value,
    pub machine: &'a MachineInfo,
    pub nonce: &'a str,
    pub iat: i64,
    pub sdk: &'a str,
}

/// A request ready to be carried to the offline activation page.
/// Non-exhaustive: it is only produced by the activator.
///
/// ```compile_fail,E0639
/// fn forge() -> tamga::offline::OfflineRequest {
///     tamga::offline::OfflineRequest {
///         kind: tamga::offline::RequestKind::Activate, text: String::new(),
///         file_name: String::new(), file_bytes: vec![], url: None,
///         nonce: String::new(), digest: String::new(),
///     }
/// }
/// ```
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct OfflineRequest {
    /// What it asks for.
    pub kind: RequestKind,
    /// The `tor1.…` text, to show as a QR code or paste into the page.
    pub text: String,
    /// The suggested `.req` file name.
    pub file_name: String,
    /// The `.req` file: the text plus one `\n`.
    pub file_bytes: Vec<u8>,
    /// `<page_base_url>/<account_id>/activate#r=<text>`, only when the
    /// activator was given a page base URL. The request travels in the
    /// fragment so no server, proxy or `Referer` header ever sees it.
    pub url: Option<String>,
    /// The request's nonce (base64url, 32 bytes).
    pub nonce: String,
    /// Lower-case hex SHA-256 of [`OfflineRequest::text`].
    pub digest: String,
}

impl std::fmt::Debug for OfflineRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineRequest")
            .field("kind", &self.kind)
            .field("file_name", &self.file_name)
            .field("digest", &self.digest)
            .field("text_len", &self.text.len())
            .finish_non_exhaustive()
    }
}

/// Lower-case hex SHA-256 of the request text, as transmitted.
pub fn request_digest(text: &str) -> String {
    hex(&Sha256::digest(text.as_bytes()))
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(char::from(DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
    out
}

/// Free text, as the server accepts it: 1 to `max` bytes, not whitespace-only,
/// and none of the Unicode categories Cc (control), Cf (format: bidi overrides,
/// zero-width characters, the BOM, the soft hyphen), Zl and Zp (line and
/// paragraph separators).
fn check_text(value: &str, max: usize, what: &'static str) -> Result<(), OfflineError> {
    if value.is_empty()
        || value.len() > max
        || value.chars().all(char::is_whitespace)
        || value.chars().any(is_forbidden_char)
    {
        return Err(OfflineError::InvalidRequest(what));
    }
    Ok(())
}

/// Code points of general category Cf (format), as of Unicode 15.0, the same
/// categories the server's `icu` check rejects. The standard library has
/// `char::is_control` (Cc) but no Cf table, hence this list: when the server's
/// Unicode version moves, regenerate it from `UnicodeData.txt` (rows whose
/// category field is `Cf`); the reference test below pins the known members.
const FORMAT: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),
    (0x0600, 0x0605),
    (0x061C, 0x061C),
    (0x06DD, 0x06DD),
    (0x070F, 0x070F),
    (0x0890, 0x0891),
    (0x08E2, 0x08E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

/// Control (Cc), format (Cf), line and paragraph separator (Zl, Zp) characters.
fn is_forbidden_char(c: char) -> bool {
    let cp = u32::from(c);
    c.is_control()
        || matches!(cp, 0x2028 | 0x2029)
        || FORMAT.iter().any(|&(lo, hi)| (lo..=hi).contains(&cp))
}

/// The SDK identifier: ordinary text shaped `<name>/<version>`.
fn check_sdk(sdk: &str) -> Result<(), OfflineError> {
    const WHAT: &str = "sdk identifier";
    check_text(sdk, MAX_SDK_BYTES, WHAT)?;
    match sdk.split_once('/') {
        Some((name, version)) if has_visible(name) && has_visible(version) => Ok(()),
        _ => Err(OfflineError::InvalidRequest(WHAT)),
    }
}

/// A fresh random nonce, base64url without padding.
/// Whether `part` holds at least one non-whitespace character.
fn has_visible(part: &str) -> bool {
    part.chars().any(|c| !c.is_whitespace())
}

/// Whether `nonce` is what [`new_nonce`] makes: base64url without padding of
/// exactly [`NONCE_BYTES`] bytes, with no stray bits in the last character.
pub(crate) fn is_canonical_nonce(nonce: &str) -> bool {
    URL_SAFE_NO_PAD
        .decode(nonce)
        .is_ok_and(|bytes| bytes.len() == NONCE_BYTES)
}

pub(crate) fn new_nonce() -> Result<String, OfflineError> {
    let mut bytes = [0u8; NONCE_BYTES];
    getrandom::fill(&mut bytes).map_err(|_| {
        OfflineError::Internal("the operating system random number generator failed")
    })?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn fingerprint_meta(descriptor: &serde_json::Value) -> Result<FingerprintMeta, OfflineError> {
    let scheme = descriptor
        .get("scheme")
        .and_then(|v| v.as_str())
        .ok_or(OfflineError::InvalidRequest("fingerprint scheme"))?;
    check_text(scheme, MAX_LABEL_BYTES, "fingerprint scheme")?;
    let source = match descriptor.get("source") {
        None | Some(serde_json::Value::Null) => None,
        Some(v) => {
            let source = v
                .as_str()
                .ok_or(OfflineError::InvalidRequest("fingerprint source"))?;
            check_text(source, MAX_LABEL_BYTES, "fingerprint source")?;
            Some(source.to_owned())
        }
    };
    Ok(FingerprintMeta {
        scheme: scheme.to_owned(),
        source,
    })
}

/// Builds the request text and its companions.
pub(crate) fn encode(
    inputs: &RequestInputs<'_>,
    page_base_url: Option<&str>,
) -> Result<OfflineRequest, OfflineError> {
    // A Postgres text column cannot store U+0000, so the server refuses it.
    if inputs.fingerprint.is_empty()
        || inputs.fingerprint.len() > MAX_FINGERPRINT_BYTES
        || inputs.fingerprint.contains('\0')
    {
        return Err(OfflineError::InvalidRequest("fingerprint length"));
    }
    check_sdk(inputs.sdk)?;
    inputs.machine.validate()?;
    let payload = Payload {
        v: 1,
        kind: inputs.kind,
        account_id: inputs.account_id,
        product_id: inputs.product_id,
        license_id: inputs.license_id,
        machine_id: inputs.machine_id,
        fingerprint: inputs.fingerprint,
        fingerprint_meta: fingerprint_meta(inputs.descriptor)?,
        machine: inputs.machine,
        nonce: inputs.nonce,
        iat: inputs.iat,
        sdk: inputs.sdk,
    };
    let json = serde_json::to_vec(&payload)
        .map_err(|_| OfflineError::InvalidRequest("request serialization"))?;
    let text = format!("{REQUEST_PREFIX}{}", URL_SAFE_NO_PAD.encode(json));
    if text.len() > MAX_REQUEST_BYTES {
        return Err(OfflineError::InvalidRequest(
            "request is longer than 1536 bytes",
        ));
    }
    Ok(wrap(
        inputs.kind,
        text,
        inputs.nonce,
        inputs.account_id,
        inputs.fingerprint,
        page_base_url,
    ))
}

/// Derives the file name, file bytes, URL and digest of an already encoded
/// request text. Also used to show a stored deactivation receipt again.
pub(crate) fn wrap(
    kind: RequestKind,
    text: String,
    nonce: &str,
    account_id: Uuid,
    fingerprint: &str,
    page_base_url: Option<&str>,
) -> OfflineRequest {
    let fp_hash = Sha256::digest(fingerprint.as_bytes());
    let file_name = format!("tamga-{}-{}.req", kind.as_str(), hex(&fp_hash[..4]));
    let mut file_bytes = text.clone().into_bytes();
    file_bytes.push(b'\n');
    let url = page_base_url.map(|base| {
        format!(
            "{}/{account_id}/activate#r={text}",
            base.trim_end_matches('/')
        )
    });
    OfflineRequest {
        kind,
        digest: request_digest(&text),
        text,
        file_name,
        file_bytes,
        url,
        nonce: nonce.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_forbidden_characters_match_the_reference_categories() {
        // One or more known members per category, by code point.
        let forbidden: &[(u32, &str)] = &[
            (0x0000, "Cc NUL"),
            (0x000A, "Cc LF"),
            (0x001F, "Cc"),
            (0x007F, "Cc DEL"),
            (0x0085, "Cc NEL"),
            (0x009F, "Cc"),
            (0x00AD, "Cf soft hyphen"),
            (0x0600, "Cf Arabic number sign"),
            (0x061C, "Cf Arabic letter mark"),
            (0x180E, "Cf Mongolian vowel separator"),
            (0x200B, "Cf zero width space"),
            (0x200E, "Cf left-to-right mark"),
            (0x200F, "Cf right-to-left mark"),
            (0x202A, "Cf LRE"),
            (0x202E, "Cf right-to-left override"),
            (0x2060, "Cf word joiner"),
            (0x2066, "Cf LRI"),
            (0x2069, "Cf PDI"),
            (0xFEFF, "Cf BOM"),
            (0xFFF9, "Cf interlinear annotation"),
            (0x1D173, "Cf musical symbol"),
            (0xE0001, "Cf language tag"),
            (0xE007F, "Cf cancel tag"),
            (0x2028, "Zl line separator"),
            (0x2029, "Zp paragraph separator"),
        ];
        for (cp, what) in forbidden {
            let c = char::from_u32(*cp).unwrap();
            assert!(
                is_forbidden_char(c),
                "U+{cp:04X} ({what}) must be forbidden"
            );
        }
        // Ordinary text, including other-script letters, spaces and punctuation.
        for c in [
            'a',
            'Z',
            '0',
            ' ',
            '-',
            '/',
            '.',
            '\u{00A0}',
            '\u{00AC}',
            '\u{00AE}',
            '\u{00E9}',
            '\u{0416}',
            '\u{4E2D}',
            '\u{1F600}',
            '\u{2000}',
            '\u{200A}',
            '\u{2027}',
            '\u{202F}',
            '\u{2065}',
            '\u{2070}',
            '\u{FEFE}',
            '\u{FF00}',
        ] {
            assert!(
                !is_forbidden_char(c),
                "U+{:04X} must be allowed",
                u32::from(c)
            );
        }
    }

    #[test]
    fn every_edge_of_the_format_table_is_pinned() {
        let mut previous_hi: Option<u32> = None;
        for &(lo, hi) in FORMAT {
            assert!(lo <= hi);
            assert!(
                previous_hi.is_none_or(|p| p < lo),
                "table is sorted and disjoint"
            );
            for cp in [lo, hi] {
                assert!(is_forbidden_char(char::from_u32(cp).unwrap()), "U+{cp:04X}");
            }
            if let Some(below) = lo.checked_sub(1).and_then(char::from_u32) {
                let adjacent = previous_hi == Some(lo - 1);
                assert_eq!(
                    is_forbidden_char(below),
                    adjacent || below.is_control() || matches!(u32::from(below), 0x2028 | 0x2029),
                    "below U+{lo:04X}"
                );
            }
            if let Some(above) = char::from_u32(hi + 1) {
                let touches_next = FORMAT.iter().any(|&(l, _)| l == hi + 1);
                assert_eq!(
                    is_forbidden_char(above),
                    touches_next
                        || above.is_control()
                        || matches!(u32::from(above), 0x2028 | 0x2029),
                    "above U+{hi:04X}"
                );
            }
            previous_hi = Some(hi);
        }
    }

    const ACCOUNT: Uuid = Uuid::from_u128(0x01936f2a_0000_7000_8000_000000000004);
    const PRODUCT: Uuid = Uuid::from_u128(0x01936f2a_0000_7000_8000_000000000005);

    fn inputs<'a>(
        descriptor: &'a serde_json::Value,
        machine: &'a MachineInfo,
        nonce: &'a str,
    ) -> RequestInputs<'a> {
        RequestInputs {
            kind: RequestKind::Activate,
            account_id: ACCOUNT,
            product_id: PRODUCT,
            license_id: None,
            machine_id: None,
            fingerprint: "fixture-fingerprint",
            descriptor,
            machine,
            nonce,
            iat: 1_796_000_000,
            sdk: "tamga-rust/0.0.0",
        }
    }

    fn decode(text: &str) -> String {
        String::from_utf8(
            URL_SAFE_NO_PAD
                .decode(text.strip_prefix(REQUEST_PREFIX).unwrap())
                .unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn members_are_in_contract_order_and_unset_ones_are_omitted() {
        let descriptor = json!({"scheme": "custom"});
        let machine = MachineInfo {
            hostname: Some("h".into()),
            cores: Some(8),
            ..Default::default()
        };
        let nonce = "A".repeat(43);
        let req = encode(&inputs(&descriptor, &machine, &nonce), None).unwrap();
        assert_eq!(
            decode(&req.text),
            format!(
                "{{\"v\":1,\"kind\":\"activate\",\"account_id\":\"{ACCOUNT}\",\
                 \"product_id\":\"{PRODUCT}\",\"license_id\":null,\"machine_id\":null,\
                 \"fingerprint\":\"fixture-fingerprint\",\
                 \"fingerprint_meta\":{{\"scheme\":\"custom\"}},\
                 \"machine\":{{\"hostname\":\"h\",\"cores\":8}},\
                 \"nonce\":\"{nonce}\",\"iat\":1796000000,\"sdk\":\"tamga-rust/0.0.0\"}}"
            )
        );
    }

    #[test]
    fn the_client_only_strength_never_reaches_the_wire() {
        let descriptor =
            json!({"scheme": "tamga-hw-v1", "source": "machine-id", "strength": "hardware"});
        let machine = MachineInfo::default();
        let req = encode(&inputs(&descriptor, &machine, "n"), None).unwrap();
        let json = decode(&req.text);
        assert!(
            json.contains(r#""fingerprint_meta":{"scheme":"tamga-hw-v1","source":"machine-id"}"#)
        );
        assert!(!json.contains("strength"));
    }

    #[test]
    fn digest_file_name_file_bytes_and_url() {
        let descriptor = json!({"scheme": "custom"});
        let machine = MachineInfo::default();
        let req = encode(
            &inputs(&descriptor, &machine, "n"),
            Some("https://console.example.com/"),
        )
        .unwrap();
        assert_eq!(req.digest, request_digest(&req.text));
        assert_eq!(req.digest.len(), 64);
        assert_eq!(req.file_bytes, format!("{}\n", req.text).into_bytes());
        let fp8 = hex(&Sha256::digest(b"fixture-fingerprint")[..4]);
        assert_eq!(req.file_name, format!("tamga-activate-{fp8}.req"));
        assert_eq!(
            req.url.as_deref(),
            Some(
                format!(
                    "https://console.example.com/{ACCOUNT}/activate#r={}",
                    req.text
                )
                .as_str()
            )
        );
        let no_url = encode(&inputs(&descriptor, &machine, "n"), None).unwrap();
        assert!(no_url.url.is_none());
    }

    #[test]
    fn oversized_and_malformed_inputs_are_typed_errors() {
        let descriptor = json!({"scheme": "custom"});
        let big_fp = "f".repeat(255);
        let big = MachineInfo {
            name: Some("x".repeat(255)),
            hostname: Some("y".repeat(255)),
            platform: Some("z".repeat(255)),
            ..Default::default()
        };
        let mut too_big = inputs(&descriptor, &big, "n");
        too_big.fingerprint = &big_fp;
        assert!(matches!(
            encode(&too_big, None),
            Err(OfflineError::InvalidRequest(_))
        ));
        let bad = MachineInfo {
            name: Some("a\nb".into()),
            ..Default::default()
        };
        assert!(encode(&inputs(&descriptor, &bad, "n"), None).is_err());
        let empty = MachineInfo {
            name: Some(String::new()),
            ..Default::default()
        };
        assert!(encode(&inputs(&descriptor, &empty, "n"), None).is_err());
        let machine = MachineInfo::default();
        assert!(encode(&inputs(&json!({}), &machine, "n"), None).is_err());
        assert!(encode(
            &inputs(&json!({"scheme": "s", "source": 3}), &machine, "n"),
            None
        )
        .is_err());
        let mut long_fp = inputs(&descriptor, &machine, "n");
        let fp = "f".repeat(256);
        long_fp.fingerprint = &fp;
        assert!(encode(&long_fp, None).is_err());
        let mut no_fp = inputs(&descriptor, &machine, "n");
        no_fp.fingerprint = "";
        assert!(encode(&no_fp, None).is_err());
        let mut long_sdk = inputs(&descriptor, &machine, "n");
        let sdk = "s".repeat(65);
        long_sdk.sdk = &sdk;
        assert!(encode(&long_sdk, None).is_err());
    }

    #[test]
    fn nonces_are_32_random_bytes_and_distinct() {
        let a = new_nonce().unwrap();
        let b = new_nonce().unwrap();
        assert_ne!(a, b);
        assert_eq!(URL_SAFE_NO_PAD.decode(&a).unwrap().len(), NONCE_BYTES);
    }

    fn rejected(machine: MachineInfo) -> bool {
        let descriptor = json!({"scheme": "custom"});
        encode(&inputs(&descriptor, &machine, "n"), None).is_err()
    }

    #[test]
    fn machine_text_rejects_control_format_and_separator_characters() {
        for bad in [
            "a\u{0}b",
            "a\nb",
            "a\u{7f}b",
            "a\u{202e}b",   // right-to-left override (Cf)
            "a\u{200b}b",   // zero-width space (Cf)
            "\u{feff}host", // BOM (Cf)
            "a\u{ad}b",     // soft hyphen (Cf)
            "a\u{2028}b",   // line separator (Zl)
            "a\u{2029}b",   // paragraph separator (Zp)
            "a\u{e0041}b",  // tag character (Cf)
            "   ",
            "\u{3000}", // ideographic space: whitespace only
            "",
        ] {
            for member in 0..3 {
                let mut machine = MachineInfo::default();
                match member {
                    0 => machine.name = Some(bad.into()),
                    1 => machine.hostname = Some(bad.into()),
                    _ => machine.platform = Some(bad.into()),
                }
                assert!(rejected(machine), "member {member}: {bad:?}");
            }
        }
        // Ordinary text, including inner spaces and non-Latin scripts, is fine.
        let descriptor = json!({"scheme": "custom"});
        let machine = MachineInfo {
            name: Some("Ünal's laptop 💻".into()),
            hostname: Some("host.example".into()),
            platform: Some("windows 11".into()),
            ..Default::default()
        };
        assert!(encode(&inputs(&descriptor, &machine, "n"), None).is_ok());
    }

    #[test]
    fn machine_numbers_must_not_be_negative() {
        for machine in [
            MachineInfo {
                cores: Some(-1),
                ..Default::default()
            },
            MachineInfo {
                memory: Some(-1),
                ..Default::default()
            },
            MachineInfo {
                disk: Some(i64::MIN),
                ..Default::default()
            },
        ] {
            assert!(rejected(machine));
        }
        let descriptor = json!({"scheme": "custom"});
        let zero = MachineInfo {
            cores: Some(0),
            memory: Some(0),
            disk: Some(0),
            ..Default::default()
        };
        assert!(encode(&inputs(&descriptor, &zero, "n"), None).is_ok());
    }

    #[test]
    fn the_sdk_identifier_is_name_slash_version_of_ordinary_text() {
        let descriptor = json!({"scheme": "custom"});
        let machine = MachineInfo::default();
        for bad in [
            "tamga-rust",
            "/1.0",
            "tamga-rust/",
            "/",
            "   ",
            "",
            "tamga\u{202e}/1",
            "tamga/1\n",
            "tamga/1\u{200b}",
        ] {
            let mut input = inputs(&descriptor, &machine, "n");
            input.sdk = bad;
            assert!(encode(&input, None).is_err(), "{bad:?}");
        }
        let mut input = inputs(&descriptor, &machine, "n");
        input.sdk = "tamga-rust/1.2.3-rc.1+build";
        assert!(encode(&input, None).is_ok());
    }

    #[test]
    fn the_fingerprint_has_only_the_length_rule() {
        let descriptor = json!({"scheme": "custom"});
        let machine = MachineInfo::default();
        // Online activation accepts any text of 1 to 255 bytes.
        for fp in [" ", "a b", "x\u{200b}y", "line\nbreak"] {
            let mut input = inputs(&descriptor, &machine, "n");
            input.fingerprint = fp;
            assert!(encode(&input, None).is_ok(), "{fp:?}");
        }
    }

    #[test]
    fn hex_is_lower_case_and_zero_padded() {
        assert_eq!(hex(&[]), "");
        assert_eq!(hex(&[0x00, 0x0f, 0xa0, 0xff]), "000fa0ff");
    }
}
