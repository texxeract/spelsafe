// SPDX-License-Identifier: Apache-2.0
//! The `stream` and `exit` features reach spelsafe-stream and spelsafe-exit through the
//! facade, with each crate's `spelsafe-error` bridge on, so a consumer needs one
//! `spelsafe` dependency rather than a second, independently pinned one.

#[cfg(feature = "stream")]
#[test]
fn stream_writes_through_the_facade_and_its_error_bridges_into_spelsafe_error() {
    use spelsafe::stream::{SafeBufWriter, StreamError, StreamResult};

    let mut out = SafeBufWriter::new(Vec::new());
    assert!(matches!(
        out.write(b"abc"),
        Ok(StreamResult::Complete { .. })
    ));
    assert!(out.finish().is_ok());

    let bridged: spelsafe::Error = StreamError::Io(std::io::Error::other("x")).into();
    assert_eq!(bridged.code(), "STREAM_WRITE_FAILED");
}

#[cfg(feature = "exit")]
#[test]
fn exit_maps_a_spelsafe_error_to_its_conventional_code_through_the_facade() {
    use spelsafe::exit::{Exit, code};

    let missing = spelsafe::Error::NotFound {
        what: "config".into(),
    };
    assert_eq!(Exit::from(&missing).code(), code::NO_INPUT);
    assert_eq!(Exit::from_code(3).code(), 3);
    assert!(Exit::SUCCESS.is_success());
}
