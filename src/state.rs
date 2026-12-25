// SPDX-License-Identifier: MIT OR Apache-2.0

//! The state file's frame: what the TPM keeps in NV, as bytes the device stores and hands back.
//! A snapshot of the whole TPM ([`crate::Janus::snapshot`]) has the same frame under its own
//! magic, so neither is ever taken for the other.
//!
//! The frame is a magic, a version, the body, and a SHA-256 digest of everything before it. The
//! digest catches a truncated or damaged file; it is not a MAC, and the file is no more secret
//! or authentic than the host keeps it. The body is [`crate::Janus::state`]'s to define.

use core::ops::RangeInclusive;
use sha2::Digest as _;
use zeroize::Zeroizing;

/// The first bytes of every state file.
const MAGIC: [u8; 8] = *b"janusTPM";
/// The body's formats this build reads, the last being the one it writes. A change to the body is a
/// new version, and every older one stays readable: `tests/formats.rs` holds files of each.
const VERSIONS: RangeInclusive<u16> = 1..=1;
/// The first bytes of every snapshot, and its body's formats, likewise: a machine suspended by one
/// build is resumed by a later one. From version 2 an object says whether it goes with an `stClear`
/// parent.
const SNAPSHOT_MAGIC: [u8; 8] = *b"janusSNP";
const SNAPSHOT_VERSIONS: RangeInclusive<u16> = 1..=2;
const HEADER: usize = MAGIC.len() + 2;
const DIGEST: usize = 32;

/// Why a state file was refused. Each means the identity it held cannot be recovered from it;
/// making a new TPM in its place would lose every secret sealed to the old one, which is the
/// caller's decision, never the engine's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateError {
    /// Not a janus state file.
    NotState,
    /// A format this build does not read.
    Version(u16),
    /// The digest does not match: the file was truncated or damaged.
    Damaged,
    /// The digest matches but the body does not describe a TPM this engine could have saved.
    Invalid,
}

impl core::fmt::Display for StateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StateError::NotState => write!(f, "not a janus TPM state file"),
            StateError::Version(v) => {
                write!(f, "TPM state format {v}, which this build cannot read")
            }
            StateError::Damaged => write!(f, "the TPM state file is truncated or damaged"),
            StateError::Invalid => write!(f, "the TPM state file describes no valid TPM"),
        }
    }
}

impl std::error::Error for StateError {}

/// What tells one saved state from another without keeping either: the digest `state` ends with.
/// A device that stores the state when it changes keeps this of what it last stored, rather than a
/// second copy of every secret in it.
///
/// `state` is what [`crate::Janus::state`] gave, or what [`crate::Janus::restore`] accepted.
pub fn fingerprint(state: &[u8]) -> [u8; DIGEST] {
    *state.last_chunk().expect("a saved state ends with its digest")
}

/// `body` in a frame.
pub fn frame(body: &[u8]) -> Zeroizing<Vec<u8>> {
    frame_as(MAGIC, *VERSIONS.end(), body)
}

/// The body `bytes` frames, and its format's version, one this build reads.
pub fn unframe(bytes: &[u8]) -> Result<(u16, &[u8]), StateError> {
    unframe_as(MAGIC, VERSIONS, bytes)
}

/// `body` in a snapshot's frame.
pub fn frame_snapshot(body: &[u8]) -> Zeroizing<Vec<u8>> {
    frame_as(SNAPSHOT_MAGIC, *SNAPSHOT_VERSIONS.end(), body)
}

/// The body a snapshot's frame holds, and its format's version, likewise.
pub fn unframe_snapshot(bytes: &[u8]) -> Result<(u16, &[u8]), StateError> {
    unframe_as(SNAPSHOT_MAGIC, SNAPSHOT_VERSIONS, bytes)
}

fn frame_as(magic: [u8; 8], version: u16, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(HEADER + body.len() + DIGEST));
    out.extend_from_slice(&magic);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(body);
    let digest = sha2::Sha256::digest(&out[..]);
    out.extend_from_slice(&digest);
    out
}

fn unframe_as(
    magic: [u8; 8],
    versions: RangeInclusive<u16>,
    bytes: &[u8],
) -> Result<(u16, &[u8]), StateError> {
    let (framed, digest) = split(magic, bytes)?;
    if sha2::Sha256::digest(framed)[..] != digest[..] {
        return Err(StateError::Damaged);
    }
    let version = u16::from_be_bytes([framed[MAGIC.len()], framed[MAGIC.len() + 1]]);
    if !versions.contains(&version) {
        return Err(StateError::Version(version));
    }
    Ok((version, &framed[HEADER..]))
}

/// A frame with `magic`, as what its digest covers and the digest: no shorter than a header and
/// a digest, so the version and the body can be read from the first part.
fn split(magic: [u8; 8], bytes: &[u8]) -> Result<(&[u8], &[u8]), StateError> {
    if bytes.len() < MAGIC.len() || bytes[..MAGIC.len()] != magic {
        return Err(StateError::NotState);
    }
    if bytes.len() < HEADER + DIGEST {
        return Err(StateError::Damaged);
    }
    Ok(bytes.split_at(bytes.len() - DIGEST))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_gives_back_its_body() {
        for body in [&b""[..], b"x", &[7; 300]] {
            assert_eq!(unframe(&frame(body)), Ok((*VERSIONS.end(), body)));
            let snapshot = frame_snapshot(body);
            assert_eq!(unframe_snapshot(&snapshot), Ok((*SNAPSHOT_VERSIONS.end(), body)));
        }
    }

    #[test]
    fn a_damaged_or_foreign_frame_is_refused() {
        let good = frame(b"some state");
        assert_eq!(unframe(b""), Err(StateError::NotState));
        assert_eq!(unframe(b"janusTP"), Err(StateError::NotState));
        assert_eq!(
            unframe(b"notjanus and more bytes than a frame needs at all"),
            Err(StateError::NotState)
        );
        assert_eq!(unframe(&good[..good.len() - 1]), Err(StateError::Damaged));
        assert_eq!(unframe(&good[..HEADER + DIGEST - 1]), Err(StateError::Damaged));
        for i in MAGIC.len()..good.len() {
            let mut bad = good.to_vec();
            bad[i] ^= 1;
            assert_eq!(unframe(&bad), Err(StateError::Damaged), "byte {i}");
        }
        // A good digest over a version this build does not know, on either side of those it does.
        for v in [0, VERSIONS.end() + 1] {
            assert_eq!(unframe(&frame_as(MAGIC, v, b"body")), Err(StateError::Version(v)));
        }
        for v in [0, SNAPSHOT_VERSIONS.end() + 1] {
            let framed = frame_as(SNAPSHOT_MAGIC, v, b"body");
            assert_eq!(unframe_snapshot(&framed), Err(StateError::Version(v)));
        }
    }

    /// Two states have one fingerprint only when they are the same bytes, their version included.
    #[test]
    fn a_fingerprint_is_the_digest_of_the_whole_state() {
        let good = frame(b"some state");
        let expected = sha2::Sha256::digest(&good[..good.len() - DIGEST]);
        assert_eq!(fingerprint(&good)[..], expected[..]);
        assert_ne!(fingerprint(&good), fingerprint(&frame(b"some stats")));
        assert_ne!(fingerprint(&good), fingerprint(&frame_as(MAGIC, 0, b"some state")));
    }

    struct Zero;

    impl crate::Platform for Zero {
        fn fill_random(&mut self, buf: &mut [u8]) {
            buf.fill(0);
        }
        fn now_ms(&mut self) -> u64 {
            0
        }
    }

    /// A whole frame around a body that is not a TPM's state, or is one with more after it.
    #[test]
    fn a_frame_around_no_valid_state_is_invalid() {
        let restore = |body: &[u8]| crate::Janus::restore(Zero, &frame(body)).err();
        assert_eq!(restore(b""), Some(StateError::Invalid));
        assert_eq!(restore(&[0; 400]), Some(StateError::Invalid));
        let good = crate::Janus::manufacture(Zero).state();
        let (_, body) = unframe(&good).unwrap();
        assert_eq!(restore(body), None);
        assert_eq!(restore(&[body, &[0]].concat()), Some(StateError::Invalid));
        assert_eq!(restore(&body[..body.len() - 1]), Some(StateError::Invalid));
        // The orderly tag is the body's last byte for a TPM that never ran.
        let mut tag = body.to_vec();
        *tag.last_mut().unwrap() = 3;
        assert_eq!(restore(&tag), Some(StateError::Invalid));
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// For every buffer of up to 44 bytes, a header and a digest and two more: a frame splits
    /// only when it starts with the magic and holds at least a header and a digest, and then
    /// into exactly the bytes the digest covers and the digest.
    #[kani::proof]
    #[kani::unwind(45)]
    fn a_frame_splits_only_into_its_parts() {
        let data: [u8; HEADER + DIGEST + 2] = kani::any();
        let len: usize = kani::any_where(|l| *l <= HEADER + DIGEST + 2);
        let bytes = &data[..len];
        if let Ok((framed, digest)) = split(MAGIC, bytes) {
            assert!(len >= HEADER + DIGEST);
            assert!(bytes[..MAGIC.len()] == MAGIC);
            assert!(framed.len() == len - DIGEST && digest.len() == DIGEST);
            assert!(framed.len() >= HEADER);
        }
    }
}
