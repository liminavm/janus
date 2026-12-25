// SPDX-License-Identifier: MIT OR Apache-2.0

//! The state file's and the snapshot's formats, held to files that builds of janus really wrote.
//!
//! `tests/formats/` has one file per format version and situation: the saved bytes, then
//! commands and what the build that saved them answered after loading them again. Every version
//! ever written stays there, and every build must load each and answer the same.
//!
//! The newest version's files are also what this build must write, byte for byte. A change to
//! what is saved therefore fails here, and the way to pass is a new version beside the old, not
//! new bytes in an old file: raise the version in `src/state.rs`, teach the decoder to read
//! both, then
//! `cargo test --test formats -- --ignored writes_the_current_formats_files`, which never
//! replaces a file, and name them in the first test.

use janus::{Janus, Locality, Platform, SelfTests};
use std::path::PathBuf;

/// Deterministic randomness, a clock that stands still, and self-tests that can be made to fail.
struct Counter {
    next: u8,
    tests: SelfTests,
}

impl Counter {
    fn new() -> Counter {
        Counter { next: 0, tests: SelfTests::Run }
    }
}

impl Platform for Counter {
    fn fill_random(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.next = self.next.wrapping_add(1);
            *b = self.next;
        }
    }
    fn now_ms(&mut self) -> u64 {
        0
    }
    fn self_tests(&mut self) -> SelfTests {
        self.tests
    }
}

const OWNER: u32 = 0x4000_0001;
const NULL: u32 = 0x4000_0007;
const NV_INDEX: u32 = 0x0100_0010;
const PERSISTENT: u32 = 0x8100_0001;
const STORAGE: &str = "0023000b00030472000000060080004300100003001000000000";
const SIGNING: &str = "0023000b000600720000001000100003001000000000";
const RSA_SIGNING: &str = "0001000b000604720000001000100800000000000000";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}

fn tpm2b(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u16).to_be_bytes()[..], b].concat()
}

/// A command; `password` authorizes its first handle.
fn command(cc: u32, handles: &[u32], password: Option<&[u8]>, params: &[u8]) -> Vec<u8> {
    let mut v = vec![0x80, if password.is_some() { 2 } else { 1 }, 0, 0, 0, 0];
    v.extend(cc.to_be_bytes());
    for h in handles {
        v.extend(h.to_be_bytes());
    }
    if let Some(p) = password {
        v.extend((9 + p.len() as u32).to_be_bytes());
        v.extend([0x40, 0, 0, 9, 0, 0, 0]);
        v.extend(tpm2b(p));
    }
    v.extend(params);
    let len = v.len() as u32;
    v[2..6].copy_from_slice(&len.to_be_bytes());
    v
}

fn ok(tpm: &mut Janus<Counter>, c: &[u8]) -> Vec<u8> {
    let r = tpm.execute(Locality::ZERO, c);
    assert_eq!(u32_at(&r, 6), 0, "{}", to_hex(c));
    r
}

fn startup(state: bool) -> Vec<u8> {
    command(0x144, &[], None, &[0, u8::from(state)])
}

fn shutdown(state: bool) -> Vec<u8> {
    command(0x145, &[], None, &[0, u8::from(state)])
}

fn primary(auth: &[u8], hierarchy: u32, template: &str) -> Vec<u8> {
    let params = [&[0, 4, 0, 0, 0, 0][..], &tpm2b(&hex(template)), &[0; 6]].concat();
    command(0x131, &[hierarchy], Some(auth), &params)
}

fn sign(key: u32, scheme: u16) -> Vec<u8> {
    let params =
        [&tpm2b(&[7; 32])[..], &scheme.to_be_bytes(), &[0, 0x0B], &hex("8024400000070000")];
    command(0x15D, &[key], Some(b""), &params.concat())
}

fn context_save(h: u32) -> Vec<u8> {
    command(0x162, &[h], None, &[])
}

fn context_load(context: &[u8]) -> Vec<u8> {
    command(0x161, &[], None, context)
}

/// `TPM2_StartAuthSession`, unsalted and unbound: `kind` 0 is HMAC, 1 policy.
fn session(kind: u8) -> Vec<u8> {
    let params = [&tpm2b(&[0x33; 16])[..], &[0, 0, kind, 0, 0x10, 0, 0x0B]].concat();
    command(0x176, &[NULL, NULL], None, &params)
}

/// PCRs 0 and 16.
const PCR_READ: &str = "8001000000140000017e00000001000b03010001";
const CLOCK: &str = "80010000000a00000181";

/// A key made and loaded under `parent`, by its handle.
fn child(tpm: &mut Janus<Counter>, parent: u32, template: &str) -> u32 {
    let params = [&[0, 4, 0, 0, 0, 0][..], &tpm2b(&hex(template)), &[0; 6]].concat();
    let made = ok(tpm, &command(0x153, &[parent], Some(b""), &params));
    let private = 2 + usize::from(u16::from_be_bytes([made[14], made[15]]));
    let public = &made[14 + private..];
    let public = 2 + usize::from(u16::from_be_bytes([public[0], public[1]]));
    let blobs = &made[14..14 + private + public];
    u32_at(&ok(tpm, &command(0x157, &[parent], Some(b""), blobs)), 10)
}

/// A TPM with something of every kind in it, and the commands that use it: an owner password, a
/// written NV index, a persistent RSA key, extended PCRs, a storage key, a key under it, a
/// running hash sequence, a loaded HMAC session, and saved contexts of a key and a policy session.
fn furnished() -> (Janus<Counter>, Vec<Vec<u8>>) {
    let mut tpm = Janus::manufacture(Counter::new());
    tpm.init();
    ok(&mut tpm, &startup(false));
    ok(&mut tpm, &command(0x129, &[OWNER], Some(b""), &tpm2b(b"owner")));
    // Ordinary, read and written by its own empty password.
    let public = [&NV_INDEX.to_be_bytes()[..], &[0, 0x0B], &hex("0204000400000008")].concat();
    let define = [&tpm2b(b"")[..], &tpm2b(&public)].concat();
    ok(&mut tpm, &command(0x12A, &[OWNER], Some(b"owner"), &define));
    let write = [&tpm2b(b"in NV...")[..], &[0, 0]].concat();
    ok(&mut tpm, &command(0x137, &[NV_INDEX, NV_INDEX], Some(b""), &write));
    let digest = [&[0, 0, 0, 1, 0, 0x0B][..], &[0x55; 32]].concat();
    for pcr in [0, 16] {
        ok(&mut tpm, &command(0x182, &[pcr], Some(b""), &digest));
    }
    let rsa = u32_at(&ok(&mut tpm, &primary(b"owner", OWNER, RSA_SIGNING)), 10);
    let to = PERSISTENT.to_be_bytes();
    ok(&mut tpm, &command(0x120, &[OWNER, rsa], Some(b"owner"), &to));
    ok(&mut tpm, &command(0x165, &[], None, &rsa.to_be_bytes()));

    let parent = u32_at(&ok(&mut tpm, &primary(b"owner", OWNER, STORAGE)), 10);
    let key = child(&mut tpm, parent, SIGNING);
    let key_context = ok(&mut tpm, &context_save(key))[10..].to_vec();
    // TPM2_HashSequenceStart, SHA-256, with a password; then some data.
    let start = [&tpm2b(b"seq")[..], &[0, 0x0B]].concat();
    let sequence = u32_at(&ok(&mut tpm, &command(0x186, &[], None, &start)), 10);
    ok(&mut tpm, &command(0x15C, &[sequence], Some(b"seq"), &tpm2b(b"the first part, ")));

    let hmac = u32_at(&ok(&mut tpm, &session(0)), 10);
    let policy = u32_at(&ok(&mut tpm, &session(1)), 10);
    // TPM2_PolicyPCR: no expected digest, PCR 0.
    ok(&mut tpm, &command(0x17F, &[policy], None, &hex("000000000001000b03010000")));
    let policy_context = ok(&mut tpm, &context_save(policy))[10..].to_vec();

    let complete = [&tpm2b(b"and the last")[..], &OWNER.to_be_bytes()].concat();
    let uses = vec![
        hex(PCR_READ),
        hex(CLOCK),
        sign(key, 0x18),
        command(0x14E, &[NV_INDEX, NV_INDEX], Some(b""), &[0, 8, 0, 0]),
        // The wrong owner password, then the right one, to define the index again.
        command(0x12A, &[OWNER], Some(b"wrong"), &define),
        command(0x12A, &[OWNER], Some(b"owner"), &define),
        command(0x13E, &[sequence], Some(b"seq"), &complete),
        // The slot the sequence left takes the saved key.
        context_load(&key_context),
        sign(sequence, 0x18),
        context_load(&policy_context),
        command(0x189, &[policy], None, &[]),
        context_save(hmac),
        // An object's context loads as often as it is asked for.
        command(0x165, &[], None, &sequence.to_be_bytes()),
        // The persistent key needs a free slot too.
        sign(PERSISTENT, 0x14),
        context_load(&key_context),
        shutdown(true),
    ];
    (tpm, uses)
}

struct Situation {
    name: &'static str,
    /// The saved bytes; which of the two formats they are, their magic says.
    saved: Vec<u8>,
    uses: Vec<Vec<u8>>,
}

/// Every situation, as this build saves it.
fn situations() -> Vec<Situation> {
    let after_startup = |state| {
        vec![
            startup(state),
            hex(PCR_READ),
            hex(CLOCK),
            sign(PERSISTENT, 0x14),
            command(0x14E, &[NV_INDEX, NV_INDEX], Some(b""), &[0, 8, 0, 0]),
            primary(b"owner", OWNER, SIGNING),
        ]
    };
    let mut all = Vec::new();

    let (tpm, uses) = furnished();
    all.push(Situation { name: "running", saved: tpm.snapshot().to_vec(), uses });
    all.push(Situation {
        name: "power-loss",
        saved: tpm.state().to_vec(),
        uses: after_startup(false),
    });

    let (mut tpm, _) = furnished();
    let key_context = ok(&mut tpm, &context_save(0x8000_0001))[10..].to_vec();
    ok(&mut tpm, &shutdown(true));
    let mut uses = after_startup(true);
    uses.push(context_load(&key_context));
    all.push(Situation { name: "shut-down", saved: tpm.state().to_vec(), uses: uses.clone() });
    tpm.init();
    all.push(Situation { name: "waiting", saved: tpm.snapshot().to_vec(), uses });

    let mut tpm = Janus::manufacture(Counter { next: 0, tests: SelfTests::Fail });
    tpm.init();
    tpm.execute(Locality::ZERO, &startup(false));
    let uses = vec![command(0x17C, &[], None, &[]), hex(CLOCK), startup(false)];
    all.push(Situation { name: "failed", saved: tpm.snapshot().to_vec(), uses });

    // Keys under a parent with stClear, which they go with: EvictControl refuses each.
    let mut tpm = Janus::manufacture(Counter::new());
    tpm.init();
    ok(&mut tpm, &startup(false));
    let st_clear = STORAGE.replacen("00030472", "00030476", 1);
    let parent = u32_at(&ok(&mut tpm, &primary(b"", OWNER, &st_clear)), 10);
    let middle = child(&mut tpm, parent, STORAGE);
    let key = child(&mut tpm, middle, SIGNING);
    let to = PERSISTENT.to_be_bytes();
    let mut uses: Vec<_> = [parent, middle, key]
        .iter()
        .map(|h| command(0x120, &[OWNER, *h], Some(b""), &to))
        .collect();
    uses.extend([sign(key, 0x18), context_save(key)]);
    all.push(Situation { name: "under-st-clear", saved: tpm.snapshot().to_vec(), uses });
    all
}

fn load(saved: &[u8]) -> Janus<Counter> {
    match &saved[..8] {
        b"janusTPM" => Janus::restore(Counter::new(), saved),
        b"janusSNP" => Janus::resume(Counter::new(), saved),
        other => panic!("{other:?} is no janus format"),
    }
    .unwrap_or_else(|e| panic!("this build does not read it: {e}"))
}

fn directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/formats")
}

/// `state-v1-power-loss.txt`: the format, its version and the situation.
fn file_name(s: &Situation) -> String {
    let format = if s.saved.starts_with(b"janusTPM") { "state" } else { "snapshot" };
    let version = u16::from_be_bytes([s.saved[8], s.saved[9]]);
    format!("{format}-v{version}-{}.txt", s.name)
}

/// Every file here loads, and the TPM it makes answers each command as the build that wrote the
/// file did.
#[test]
fn every_format_ever_written_still_loads_and_answers_the_same() {
    let mut seen = Vec::new();
    for entry in std::fs::read_dir(directory()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines = text.lines();
        let mut tpm = load(&hex(lines.next().unwrap()));
        for (i, line) in lines.enumerate() {
            let (c, expected) = line.split_once(' ').unwrap();
            let r = tpm.execute(Locality::ZERO, &hex(c));
            assert_eq!(to_hex(&r), expected, "{name}: command {}, {c}", i + 1);
        }
        seen.push(name);
    }
    for written in [
        "snapshot-v1-running.txt",
        "snapshot-v1-waiting.txt",
        "snapshot-v1-failed.txt",
        "state-v1-power-loss.txt",
        "state-v1-shut-down.txt",
        "snapshot-v2-running.txt",
        "snapshot-v2-waiting.txt",
        "snapshot-v2-failed.txt",
        "snapshot-v2-under-st-clear.txt",
    ] {
        assert!(seen.iter().any(|n| n == written), "{written} is gone");
    }
}

/// What this build saves is, byte for byte, what the file for its format version holds.
#[test]
fn this_build_writes_the_format_its_version_names() {
    for s in situations() {
        let name = file_name(&s);
        let text = std::fs::read_to_string(directory().join(&name))
            .unwrap_or_else(|e| panic!("{name}: {e}; see this file's introduction"));
        assert!(
            text.lines().next() == Some(&to_hex(&s.saved)),
            "{name}: what is saved changed without a new format version"
        );
    }
}

#[test]
#[ignore = "writes the files the other tests read"]
fn writes_the_current_formats_files() {
    for s in situations() {
        let path = directory().join(file_name(&s));
        if path.exists() {
            continue;
        }
        let mut tpm = load(&s.saved);
        let mut text = to_hex(&s.saved) + "\n";
        for c in &s.uses {
            let r = tpm.execute(Locality::ZERO, c);
            text += &format!("{} {}\n", to_hex(c), to_hex(&r));
        }
        std::fs::write(path, text).unwrap();
    }
}
