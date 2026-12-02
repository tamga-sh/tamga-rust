//! The macOS reader, written over a thin system seam: [`MacosSystem`] is what
//! the `unsafe` IOKit code in `macos.rs` implements, and everything that decides
//! what the text means is safe code that runs on every OS.

use zeroize::Zeroizing;

use super::normalise;
use super::placeholder::gate;
use super::{Reader, Reading, Source, Unavailable};

pub(super) const MACOS_ORDER: &[Source] = &[
    Source::PlatformUuid,
    Source::SmbiosSerial,
    Source::OsMachineId,
];

/// The native calls the macOS reader needs.
pub(super) trait MacosSystem {
    /// A string property of `IOPlatformExpertDevice`.
    fn platform_property(&self, key: &str) -> Result<Zeroizing<String>, Unavailable>;
}

/// The macOS reader: `IOPlatformUUID` and `IOPlatformSerialNumber`.
pub(super) struct MacosReader<S>(pub(super) S);

impl<S: MacosSystem> Reader for MacosReader<S> {
    fn default_order(&self) -> &'static [Source] {
        MACOS_ORDER
    }

    fn read(&self, source: Source) -> Reading {
        match source {
            Source::PlatformUuid => {
                let text = self.0.platform_property("IOPlatformUUID")?;
                normalise::uuid_text(text.as_bytes()).and_then(gate)
            }
            Source::SmbiosSerial => {
                let text = self.0.platform_property("IOPlatformSerialNumber")?;
                normalise::serial(text.as_bytes()).and_then(gate)
            }
            // macOS has no OS-install id and none of the other sources.
            Source::SmbiosSystemUuid
            | Source::BootDiskSerial
            | Source::PermanentMac
            | Source::OsMachineId => Err(Unavailable::NotOnThisPlatform),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(Vec<(&'static str, Result<&'static str, Unavailable>)>);

    impl MacosSystem for Fake {
        fn platform_property(&self, key: &str) -> Result<Zeroizing<String>, Unavailable> {
            self.0
                .iter()
                .find(|(name, _)| *name == key)
                .map_or(Err(Unavailable::Missing), |(_, value)| {
                    value.map(|text| Zeroizing::new(text.to_owned()))
                })
        }
    }

    #[test]
    fn the_platform_uuid_is_parsed_and_lowercased() {
        let reader = MacosReader(Fake(vec![(
            "IOPlatformUUID",
            Ok("  4C4C4544-0042-3510-8039-B7C04F594D32\n"),
        )]));
        assert_eq!(
            reader.read(Source::PlatformUuid).unwrap().as_str(),
            "4c4c4544-0042-3510-8039-b7c04f594d32"
        );
    }

    #[test]
    fn the_serial_keeps_its_case_and_a_filler_is_a_placeholder() {
        let reader = MacosReader(Fake(vec![("IOPlatformSerialNumber", Ok("C02XY1ZZJGH5"))]));
        assert_eq!(
            reader.read(Source::SmbiosSerial).unwrap().as_str(),
            "C02XY1ZZJGH5"
        );

        let filler = MacosReader(Fake(vec![(
            "IOPlatformSerialNumber",
            Ok("System Serial Number"),
        )]));
        assert_eq!(
            filler.read(Source::SmbiosSerial).unwrap_err(),
            Unavailable::Placeholder
        );
    }

    #[test]
    fn a_property_failure_is_the_sources_reason() {
        let reader = MacosReader(Fake(vec![
            (
                "IOPlatformUUID",
                Err(Unavailable::IoError { os_code: None }),
            ),
            ("IOPlatformSerialNumber", Err(Unavailable::Missing)),
        ]));
        assert_eq!(
            reader.read(Source::PlatformUuid).unwrap_err(),
            Unavailable::IoError { os_code: None }
        );
        assert_eq!(
            reader.read(Source::SmbiosSerial).unwrap_err(),
            Unavailable::Missing
        );
    }

    #[test]
    fn every_other_source_is_not_on_this_platform() {
        let reader = MacosReader(Fake(vec![]));
        for source in [
            Source::SmbiosSystemUuid,
            Source::BootDiskSerial,
            Source::PermanentMac,
            Source::OsMachineId,
        ] {
            assert_eq!(
                reader.read(source).unwrap_err(),
                Unavailable::NotOnThisPlatform
            );
        }
        assert_eq!(
            reader.default_order(),
            &[
                Source::PlatformUuid,
                Source::SmbiosSerial,
                Source::OsMachineId
            ]
        );
    }

    #[test]
    fn text_with_a_nul_or_non_ascii_is_missing_never_truncated() {
        let reader = MacosReader(Fake(vec![
            (
                "IOPlatformUUID",
                Ok("4C4C4544-0042-3510-8039-B7C04F59\u{0}D32"),
            ),
            ("IOPlatformSerialNumber", Ok("C02\u{0}XY1")),
        ]));
        assert_eq!(
            reader.read(Source::PlatformUuid).unwrap_err(),
            Unavailable::Missing
        );
        assert_eq!(
            reader.read(Source::SmbiosSerial).unwrap_err(),
            Unavailable::Missing
        );

        let non_ascii = MacosReader(Fake(vec![("IOPlatformSerialNumber", Ok("C02\u{e9}XY1"))]));
        assert_eq!(
            non_ascii.read(Source::SmbiosSerial).unwrap_err(),
            Unavailable::Missing
        );
    }

    /// Failure paths carry reasons, never the text that was read.
    #[test]
    fn failure_paths_never_print_a_raw_value() {
        use crate::fingerprint::hardware::Detector;

        let reader = MacosReader(Fake(vec![
            ("IOPlatformUUID", Ok("SECRETMARK-not-a-uuid")),
            ("IOPlatformSerialNumber", Ok("SECRETMARK\u{1}")),
        ]));
        let detector = Detector::new("0198a3b1-7c4e-7d21-8f3a-2b6c5d9e1a40")
            .unwrap()
            .allow_os_install_ids(true);
        let err = detector.detect_with(&reader).unwrap_err();
        for text in [
            format!("{err}"),
            format!("{err:?}"),
            format!("{detector:?}"),
        ] {
            assert!(!text.contains("SECRETMARK"), "{text}");
        }
        assert_eq!(
            err.to_string(),
            "no usable hardware fingerprint source: platform-uuid=missing, \
             smbios-serial=missing, os-machine-id=not-on-this-platform"
        );
        assert!(std::error::Error::source(&err).is_none());
    }
}
