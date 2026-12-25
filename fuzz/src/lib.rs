// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the fuzz targets share: a deterministic platform and the response invariants every
//! answer must keep, whatever the command was.

use std::cell::Cell;
use std::rc::Rc;

use janus::{Janus, Locality, Platform, SelfTests};

/// A deterministic platform whose self-tests fail while the flag it shares is set, so the
/// record targets can drive the TPM into failure mode.
pub struct Fixed(Rc<Cell<bool>>);

impl Fixed {
    /// The platform and its self-test failure flag.
    pub fn new() -> (Fixed, Rc<Cell<bool>>) {
        let fail = Rc::new(Cell::new(false));
        (Fixed(fail.clone()), fail)
    }
}

impl Platform for Fixed {
    fn fill_random(&mut self, buf: &mut [u8]) {
        buf.fill(0x5A);
    }
    fn now_ms(&mut self) -> u64 {
        0
    }
    // The known answers are the unit tests' to check; run here they would cost each input
    // far more than the command it carries.
    fn self_tests(&mut self) -> SelfTests {
        if self.0.get() { SelfTests::Fail } else { SelfTests::Skip }
    }
}

/// `TPM2_Startup(CLEAR)`.
pub const STARTUP: [u8; 12] = [0x80, 0x01, 0, 0, 0, 0x0C, 0, 0, 0x01, 0x44, 0, 0];

/// A response is a well-formed frame: a known tag, a size field equal to its length, and, when
/// it is an error, exactly the ten-byte header.
pub fn check_response(rsp: &[u8]) {
    assert!(rsp.len() >= 10, "a response shorter than its header");
    let tag = u16::from_be_bytes([rsp[0], rsp[1]]);
    assert!(tag == 0x8001 || tag == 0x8002, "response tag {tag:#x}");
    let size = u32::from_be_bytes(rsp[2..6].try_into().unwrap());
    assert_eq!(size as usize, rsp.len(), "the size field disagrees with the response");
    let rc = u32::from_be_bytes(rsp[6..10].try_into().unwrap());
    if rc != 0 {
        assert_eq!(rsp.len(), 10, "an error response carries a body");
        assert_eq!(tag, 0x8001, "an error response with a session tag");
    }
    assert!(rsp.len() <= 4096, "a response larger than MAX_RESPONSE_SIZE");
}

/// The kernel's null primary template: ECC P-256, restricted decrypt, AES-128-CFB.
const PARENT: [u8; 26] = [
    0x00, 0x23, 0x00, 0x0B, 0x00, 0x03, 0x04, 0x72, 0x00, 0x00, 0x00, 0x06, 0x00, 0x80, 0x00, 0x43,
    0x00, 0x10, 0x00, 0x03, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
];

fn command(tag: u16, cc: u32, body: &[u8]) -> Vec<u8> {
    let mut v = tag.to_be_bytes().to_vec();
    v.extend_from_slice(&((10 + body.len()) as u32).to_be_bytes());
    v.extend_from_slice(&cc.to_be_bytes());
    v.extend_from_slice(body);
    v
}

fn run(tpm: &mut Janus<Fixed>, cmd: &[u8]) -> Vec<u8> {
    let r = tpm.execute(Locality::ZERO, cmd);
    assert_eq!(&r[6..10], &[0; 4], "preparing the TPM failed: {cmd:02x?}");
    r
}

/// A started TPM holding what the context and session paths need to be reachable: a primary
/// key at 0x80000000, an owner key made persistent at 0x81000001, systemd-pcrlock's extend
/// index at 0x01d10201, an HMAC session at 0x02000000, and, saved and out of memory, another
/// primary key and another session. Returns the TPM, its self-test failure flag and the two
/// saved `TPMS_CONTEXT`s, which are the same on every run because [`Fixed`] is.
pub fn prepared() -> (Janus<Fixed>, Rc<Cell<bool>>, Vec<Vec<u8>>) {
    let (platform, fail) = Fixed::new();
    let mut tpm = Janus::manufacture(platform);
    tpm.init();
    run(&mut tpm, &STARTUP);
    let mut create = 0x4000_0007u32.to_be_bytes().to_vec();
    create.extend_from_slice(&[0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0]);
    create.extend_from_slice(&[0, 4, 0, 0, 0, 0]);
    create.extend_from_slice(&(PARENT.len() as u16).to_be_bytes());
    create.extend_from_slice(&PARENT);
    create.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let create = command(0x8002, 0x131, &create);
    let mut session = 0x4000_0007u32.to_be_bytes().to_vec();
    session.extend_from_slice(&0x4000_0007u32.to_be_bytes());
    session.extend_from_slice(&[0, 16]);
    session.extend_from_slice(&[0x33; 16]);
    session.extend_from_slice(&[0, 0, 0, 0x00, 0x10, 0x00, 0x0B]);
    let session = command(0x8001, 0x176, &session);
    let save = |h: u32| command(0x8001, 0x162, &h.to_be_bytes());
    let flush = |h: u32| command(0x8001, 0x165, &h.to_be_bytes());
    run(&mut tpm, &create);
    run(&mut tpm, &create);
    let object = run(&mut tpm, &save(0x8000_0001))[10..].to_vec();
    run(&mut tpm, &flush(0x8000_0001));
    let owner = [&0x4000_0001u32.to_be_bytes()[..], &create[14..]].concat();
    run(&mut tpm, &command(0x8002, 0x131, &owner));
    let mut evict = 0x4000_0001u32.to_be_bytes().to_vec();
    evict.extend_from_slice(&0x8000_0001u32.to_be_bytes());
    evict.extend_from_slice(&[0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0]);
    evict.extend_from_slice(&0x8100_0001u32.to_be_bytes());
    run(&mut tpm, &command(0x8002, 0x120, &evict));
    run(&mut tpm, &flush(0x8000_0001));
    // tests/corpus/01-tpm2-setup's NV_DefineSpace.
    let mut define = 0x4000_0001u32.to_be_bytes().to_vec();
    define.extend_from_slice(&[0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0]);
    define.extend_from_slice(&[0, 0, 0, 0x0E, 0x01, 0xD1, 0x02, 0x01, 0, 0x0B]);
    define.extend_from_slice(&[0x0C, 0x06, 0x00, 0x46, 0, 0, 0, 0x20]);
    run(&mut tpm, &command(0x8002, 0x12A, &define));
    run(&mut tpm, &session);
    run(&mut tpm, &session);
    let saved_session = run(&mut tpm, &save(0x0200_0001))[10..].to_vec();
    (tpm, fail, vec![object, saved_session])
}

/// Runs a record stream (see the `sequence` target) into `tpm`, checking every response.
pub fn run_records(tpm: &mut Janus<Fixed>, fail: &Cell<bool>, data: &[u8]) {
    let mut locality = Locality::ZERO;
    let mut rest = data;
    while let Some((&op, tail)) = rest.split_first() {
        rest = tail;
        match op {
            0 => tpm.init(),
            1..=5 => locality = Locality::new(op - 1).unwrap(),
            6 => fail.set(!fail.get()),
            _ => {
                if rest.len() < 2 {
                    return;
                }
                let n = usize::from(u16::from_be_bytes([rest[0], rest[1]])).min(rest.len() - 2);
                let (cmd, tail) = rest[2..].split_at(n);
                rest = tail;
                check_response(&tpm.execute(locality, cmd));
            }
        }
    }
}

/// `cmd` as one record.
fn record(cmd: &[u8]) -> Vec<u8> {
    let mut r = vec![0xFF];
    r.extend_from_slice(&(cmd.len() as u16).to_be_bytes());
    r.extend_from_slice(cmd);
    r
}

/// A ContextLoad of `context`, as one record.
pub fn context_load_record(context: &[u8]) -> Vec<u8> {
    record(&command(0x8001, 0x161, context))
}

/// A TPM that holds a persistent RSA signing key at 0x81000001. Apart from [`prepared`], whose
/// TPM is made for every input, since an RSA key takes much longer to make.
pub fn with_rsa_key() -> Janus<Fixed> {
    let mut tpm = Janus::manufacture(Fixed::new().0);
    tpm.init();
    run(&mut tpm, &STARTUP);
    let password = [0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0];
    // TPMT_PUBLIC: RSA-2048, SHA-256, unrestricted, sign and decrypt, no scheme.
    let template = [
        0x00, 0x01, 0x00, 0x0B, 0x00, 0x06, 0x00, 0x72, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x08,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    let mut create = 0x4000_0001u32.to_be_bytes().to_vec();
    create.extend_from_slice(&password);
    create.extend_from_slice(&[0, 4, 0, 0, 0, 0]);
    create.extend_from_slice(&(template.len() as u16).to_be_bytes());
    create.extend_from_slice(&template);
    create.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    run(&mut tpm, &command(0x8002, 0x131, &create));
    let mut evict = 0x4000_0001u32.to_be_bytes().to_vec();
    evict.extend_from_slice(&0x8000_0000u32.to_be_bytes());
    evict.extend_from_slice(&password);
    evict.extend_from_slice(&0x8100_0001u32.to_be_bytes());
    run(&mut tpm, &command(0x8002, 0x120, &evict));
    tpm
}

/// Records that use what a restored TPM may hold, each through the command that trusts it most:
/// a signature by the key at 0x81000001, an extend of [`prepared`]'s index, and a session saved
/// beside whatever was saved before.
pub fn use_what_it_holds() -> Vec<u8> {
    let password = [0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0];
    let sign = |scheme: u8| {
        let mut c = 0x8100_0001u32.to_be_bytes().to_vec();
        c.extend_from_slice(&password);
        c.extend_from_slice(&[0, 0x20]);
        c.extend_from_slice(&[0x77; 32]);
        c.extend_from_slice(&[0, scheme, 0, 0x0B, 0x80, 0x24, 0x40, 0, 0, 7, 0, 0]);
        command(0x8002, 0x15D, &c)
    };
    let mut extend = [0x01D1_0201u32.to_be_bytes(); 2].concat();
    extend.extend_from_slice(&password);
    extend.extend_from_slice(&[0, 4, 1, 2, 3, 4]);
    let mut session = [0x4000_0007u32.to_be_bytes(); 2].concat();
    session.extend_from_slice(&[0, 16]);
    session.extend_from_slice(&[0x33; 16]);
    session.extend_from_slice(&[0, 0, 0, 0x00, 0x10, 0x00, 0x0B]);
    let save = |h: u32| command(0x8001, 0x162, &h.to_be_bytes());
    let commands = [
        sign(0x14), // RSASSA
        sign(0x18), // ECDSA
        command(0x8002, 0x136, &extend),
        command(0x8001, 0x176, &session),
        // Whichever slot it took.
        save(0x0200_0000),
        save(0x0200_0001),
        save(0x0200_0002),
    ];
    commands.iter().flat_map(|c| record(c)).collect()
}

/// The `state` and `snapshot` targets' input: a record stream after its length, then the body,
/// which must be read to its last byte and so cannot come first.
pub fn split_input(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = input.split_first_chunk::<2>()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))
}

/// The input [`split_input`] splits.
pub fn join_input(records: &[u8], body: &[u8]) -> Vec<u8> {
    let len = u16::try_from(records.len()).expect("a seed's records are short");
    [&len.to_be_bytes()[..], records, body].concat()
}

/// The format this build saves a snapshot in; it reads every one from 1.
pub const SNAPSHOT_VERSION: u16 = 2;

/// A state file around `body`: the magic, format 1, the body and its SHA-256, as janus frames
/// it, so the `state` target reaches the body's decoder rather than the digest check.
pub fn state_file(body: &[u8]) -> Vec<u8> {
    framed(b"janusTPM", 1, body)
}

/// A snapshot around `body` in format `version`, likewise, for the `snapshot` target.
pub fn snapshot_file(version: u16, body: &[u8]) -> Vec<u8> {
    framed(b"janusSNP", version, body)
}

fn framed(magic: &[u8; 8], version: u16, body: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    let mut v = magic.to_vec();
    v.extend_from_slice(&version.to_be_bytes());
    v.extend_from_slice(body);
    let digest = sha2::Sha256::digest(&v);
    v.extend_from_slice(&digest);
    v
}

/// The body of a state file or a snapshot: what [`state_file`] or [`snapshot_file`] wrapped.
pub fn state_body(file: &[u8]) -> &[u8] {
    &file[10..file.len() - 32]
}
