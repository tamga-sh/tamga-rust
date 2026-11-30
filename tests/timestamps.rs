//! Wire-timestamp decoding. Every model timestamp is a `jiff::Timestamp`
//! (RFC 3339 UTC instant); these tests pin what the server can actually send
//! and what the SDK must refuse, so a future dependency swap cannot change
//! either silently.

use tamga::models::machine::MachineResource;

fn machine_with(created: &str, last: Option<&str>, next: Option<&str>) -> serde_json::Value {
    serde_json::json!({
        "type": "machines",
        "id": uuid::Uuid::nil().to_string(),
        "attributes": {
            "fingerprint": "fp", "cores": null, "memory": null, "disk": null, "ip": null,
            "hostname": null, "platform": null, "name": null,
            "heartbeat_status": "ALIVE",
            "last_heartbeat_at": last, "next_heartbeat_at": next, "last_check_out_at": null,
            "metadata": {},
            "created": created, "updated": created,
        }
    })
}

fn decode(created: &str) -> Result<MachineResource, serde_json::Error> {
    serde_json::from_value(machine_with(created, None, None))
}

#[test]
fn z_and_numeric_zero_offset_decode_to_the_same_instant() {
    let z = decode("2026-01-01T00:00:00Z").unwrap();
    let off = decode("2026-01-01T00:00:00+00:00").unwrap();
    assert_eq!(z.attributes.created, off.attributes.created);
    assert_eq!(z.attributes.created.as_second(), 1_767_225_600);
}

#[test]
fn a_non_utc_offset_is_normalised_to_the_utc_instant() {
    let m = decode("2026-01-01T02:00:00+02:00").unwrap();
    assert_eq!(m.attributes.created.as_second(), 1_767_225_600);
}

#[test]
fn postgres_microsecond_and_full_nanosecond_fractions_are_kept() {
    let micros = decode("2026-01-01T00:00:00.123456Z").unwrap();
    assert_eq!(micros.attributes.created.subsec_nanosecond(), 123_456_000);
    let nanos = decode("2026-01-01T00:00:00.123456789Z").unwrap();
    assert_eq!(nanos.attributes.created.subsec_nanosecond(), 123_456_789);
}

#[test]
fn a_timestamp_without_an_offset_is_refused() {
    // A naive timestamp has no instant; guessing UTC would silently shift
    // every expiry by the server's offset if it were ever wrong.
    assert!(decode("2026-01-01T00:00:00").is_err());
    assert!(decode("2026-01-01").is_err());
}

#[test]
fn an_impossible_calendar_date_is_refused() {
    assert!(decode("2026-02-30T00:00:00Z").is_err());
}

#[test]
fn observed_window_is_the_gap_between_the_two_server_stamps() {
    let m: MachineResource = serde_json::from_value(machine_with(
        "2026-01-01T00:00:00Z",
        Some("2026-01-01T00:00:00Z"),
        Some("2026-01-01T00:01:30Z"),
    ))
    .unwrap();
    assert_eq!(
        m.attributes.observed_heartbeat_window(),
        Some(std::time::Duration::from_secs(90))
    );
}

#[test]
fn observed_window_is_none_when_the_deadline_precedes_the_last_ping() {
    // Skew between the two stamps must read as "no window", never as a huge
    // wrapped-around duration.
    let m: MachineResource = serde_json::from_value(machine_with(
        "2026-01-01T00:00:00Z",
        Some("2026-01-01T00:01:30Z"),
        Some("2026-01-01T00:00:00Z"),
    ))
    .unwrap();
    assert_eq!(m.attributes.observed_heartbeat_window(), None);
}

#[test]
fn observed_window_of_zero_is_a_zero_duration() {
    let m: MachineResource = serde_json::from_value(machine_with(
        "2026-01-01T00:00:00Z",
        Some("2026-01-01T00:00:00Z"),
        Some("2026-01-01T00:00:00Z"),
    ))
    .unwrap();
    assert_eq!(
        m.attributes.observed_heartbeat_window(),
        Some(std::time::Duration::ZERO)
    );
}

#[test]
fn a_decoded_timestamp_serialises_back_to_rfc3339_utc() {
    let m = decode("2026-01-01T02:00:00+02:00").unwrap();
    let json = serde_json::to_value(&m).unwrap();
    assert_eq!(json["attributes"]["created"], "2026-01-01T00:00:00Z");
}
