// SPDX-License-Identifier: MIT OR Apache-2.0

//! A snapshot's body, in a valid frame of each format janus reads, into `Janus::resume`. Refusing
//! it is fine; a panic is not. A body it accepts must snapshot back to exactly the same bytes, or
//! from an older format to ones that do; save a state file that restores; and answer commands as it
//! stands, the input's own records among them, then start again after a `_TPM_Init`.

#![no_main]

use janus::{Janus, Locality};
use janus_fuzz::{
    Fixed, SNAPSHOT_VERSION, STARTUP, check_response, run_records, snapshot_file, split_input,
};
use libfuzzer_sys::fuzz_target;

fn capability(property: u32) -> Vec<u8> {
    let mut v = vec![0x80, 0x01, 0, 0, 0, 22, 0, 0, 0x01, 0x7A];
    v.extend_from_slice(&1u32.to_be_bytes());
    v.extend_from_slice(&property.to_be_bytes());
    v.extend_from_slice(&64u32.to_be_bytes());
    v
}

fuzz_target!(|input: &[u8]| {
    let Some((records, body)) = split_input(input) else { return };
    for version in 1..=SNAPSHOT_VERSION {
        resume(version, records, body);
    }
});

fn resume(version: u16, records: &[u8], body: &[u8]) {
    let file = snapshot_file(version, body);
    let (platform, fail) = Fixed::new();
    let Ok(mut tpm) = Janus::resume(platform, &file) else { return };
    let again = tpm.snapshot();
    if version == SNAPSHOT_VERSION {
        assert_eq!(&again[..], &file[..], "a resumed TPM snapshots back differently");
    } else {
        let newer = Janus::resume(Fixed::new().0, &again).expect("its snapshot resumes");
        assert_eq!(newer.snapshot(), again, "a resumed TPM snapshots back differently");
    }
    assert!(Janus::restore(Fixed::new().0, &tpm.state()).is_ok(), "its state does not restore");
    for property in [0x0100_0000, 0x0200_0000, 0x0300_0000, 0x8000_0000, 0x8100_0000] {
        check_response(&tpm.execute(Locality::ZERO, &capability(property)));
    }
    run_records(&mut tpm, &fail, records);
    fail.set(false);
    tpm.init();
    check_response(&tpm.execute(Locality::ZERO, &STARTUP));
}
