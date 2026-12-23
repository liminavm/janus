// SPDX-License-Identifier: MIT OR Apache-2.0

//! No secret a guest gives the TPM is left in memory the engine freed.

use janus::{Janus, Locality, Platform};
use janus_wipe::{Watching, watch};

#[global_allocator]
static ALLOCATOR: Watching = Watching;

/// 32 bytes that occur nowhere else.
const SECRET: &[u8] = b"a secret that must not be found!";

struct Counting(u8);

impl Platform for Counting {
    fn fill_random(&mut self, buf: &mut [u8]) {
        for b in buf {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
    }
    fn now_ms(&mut self) -> u64 {
        0
    }
}

const OWNER: u32 = 0x4000_0001;

fn tpm2b(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u16).to_be_bytes()[..], b].concat()
}

/// A command whose handles are each authorized with the password `pw`, or by nothing.
fn command(cc: u32, handles: &[u32], pw: Option<&[u8]>, params: &[u8]) -> Vec<u8> {
    let mut v = if pw.is_some() { vec![0x80, 0x02] } else { vec![0x80, 0x01] };
    v.extend_from_slice(&[0; 4]);
    v.extend_from_slice(&cc.to_be_bytes());
    for h in handles {
        v.extend_from_slice(&h.to_be_bytes());
    }
    if let Some(pw) = pw {
        let session = [&0x4000_0009u32.to_be_bytes()[..], &[0, 0, 0], &tpm2b(pw)].concat();
        v.extend_from_slice(&(session.len() as u32).to_be_bytes());
        v.extend_from_slice(&session);
    }
    v.extend_from_slice(params);
    let n = v.len() as u32;
    v[2..6].copy_from_slice(&n.to_be_bytes());
    v
}

/// Sends `c`, watching, and requires success.
#[track_caller]
fn send(tpm: &mut Janus<Counting>, what: &str, c: &[u8]) -> Vec<u8> {
    let rsp = watch(what, SECRET, || tpm.execute(Locality::ZERO, c));
    assert_eq!(rsp[6..10], [0; 4], "{what}");
    rsp
}

fn started() -> Janus<Counting> {
    let mut tpm = Janus::manufacture(Counting(0));
    tpm.init();
    send(&mut tpm, "Startup", &command(0x144, &[], None, &[0, 0]));
    tpm
}

/// TPM2_CreatePrimary in the owner hierarchy.
fn primary(tpm: &mut Janus<Counting>, sensitive: &[u8], template: &[u8]) -> u32 {
    let params = [&tpm2b(sensitive)[..], &tpm2b(template), &[0, 0], &[0, 0, 0, 0]].concat();
    let rsp = send(tpm, "CreatePrimary", &command(0x131, &[OWNER], Some(b""), &params));
    u32::from_be_bytes(rsp[10..14].try_into().unwrap())
}

/// An ECC P-256 storage key.
const PARENT: [u8; 26] = [
    0x00, 0x23, 0x00, 0x0B, 0x00, 0x03, 0x04, 0x72, 0x00, 0x00, 0x00, 0x06, 0x00, 0x80, 0x00, 0x43,
    0x00, 0x10, 0x00, 0x03, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
];
/// Sealed data its authValue unseals: KEYEDHASH, fixedTPM, fixedParent, userWithAuth, noDA.
const SEALED: [u8; 14] =
    [0x00, 0x08, 0x00, 0x0B, 0x00, 0x00, 0x04, 0x52, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00];

#[test]
fn a_hierarchys_new_authorization_is_wiped() {
    let mut tpm = started();
    send(&mut tpm, "HierarchyChangeAuth", &command(0x129, &[OWNER], Some(b""), &tpm2b(SECRET)));
    let again = command(0x129, &[OWNER], Some(SECRET), &tpm2b(SECRET));
    send(&mut tpm, "HierarchyChangeAuth with the secret as its password", &again);
}

#[test]
fn sealed_data_is_wiped_from_its_creation_to_its_unsealing() {
    let mut tpm = started();
    let parent = primary(&mut tpm, &[0, 0, 0, 0], &PARENT);
    // Its authValue is empty and its data the secret, then the other way round.
    for (auth, data) in [(&b""[..], SECRET), (SECRET, &b"not a secret"[..])] {
        let sensitive = [tpm2b(auth), tpm2b(data)].concat();
        let params = [&tpm2b(&sensitive)[..], &tpm2b(&SEALED), &[0, 0], &[0, 0, 0, 0]].concat();
        let rsp = send(&mut tpm, "Create", &command(0x153, &[parent], Some(b""), &params));
        let n = usize::from(u16::from_be_bytes([rsp[14], rsp[15]]));
        let m = usize::from(u16::from_be_bytes([rsp[16 + n], rsp[17 + n]]));
        let areas = &rsp[14..18 + n + m];
        let rsp = send(&mut tpm, "Load", &command(0x157, &[parent], Some(b""), areas));
        let item = u32::from_be_bytes(rsp[10..14].try_into().unwrap());
        let rsp = send(&mut tpm, "Unseal", &command(0x15E, &[item], Some(auth), &[]));
        assert_eq!(rsp[14..16 + data.len()], tpm2b(data));

        let context = send(&mut tpm, "ContextSave", &command(0x162, &[item], None, &[]));
        send(&mut tpm, "FlushContext", &command(0x165, &[], None, &item.to_be_bytes()));
        let rsp = send(&mut tpm, "ContextLoad", &command(0x161, &[], None, &context[10..]));
        let item: [u8; 4] = rsp[10..14].try_into().unwrap();
        send(&mut tpm, "FlushContext", &command(0x165, &[], None, &item));
    }
    // A primary object's data goes into its derivation too.
    let sensitive = [tpm2b(b""), tpm2b(SECRET)].concat();
    primary(&mut tpm, &sensitive, &SEALED);
}

#[test]
fn a_saved_tpm_leaves_none_of_its_secrets_behind() {
    let mut tpm = started();
    send(&mut tpm, "HierarchyChangeAuth", &command(0x129, &[OWNER], Some(b""), &tpm2b(SECRET)));
    // The platform hierarchy's is kept apart from the rest, with what a Resume carries.
    let platform = command(0x129, &[0x4000_000C], Some(b""), &tpm2b(SECRET));
    send(&mut tpm, "HierarchyChangeAuth", &platform);
    let state = watch("state", SECRET, || tpm.state());
    let snapshot = watch("snapshot", SECRET, || tpm.snapshot());
    for saved in [&state, &snapshot] {
        assert!(saved.windows(SECRET.len()).any(|w| w == SECRET), "the secret is in it");
    }

    // Every stage the TPM passes through: stopped, refused a Startup, running, resumed.
    watch("_TPM_Init", SECRET, || tpm.init());
    let refused = watch("a refused Startup", SECRET, || {
        tpm.execute(Locality::new(4).unwrap(), &command(0x144, &[], None, &[0, 0]))
    });
    assert_eq!(refused[6..10], [0, 0, 0x09, 0x07], "TPM_RC_LOCALITY");
    send(&mut tpm, "Startup", &command(0x144, &[], None, &[0, 0]));
    send(&mut tpm, "Shutdown(STATE)", &command(0x145, &[], None, &[0, 1]));
    watch("_TPM_Init", SECRET, || tpm.init());
    send(&mut tpm, "Startup(STATE)", &command(0x144, &[], None, &[0, 1]));
    watch("dropping the TPM", SECRET, || drop(tpm));
    watch("restore", SECRET, || Janus::restore(Counting(0), &state).map(|_| ())).unwrap();
    watch("resume", SECRET, || Janus::resume(Counting(0), &snapshot).map(|_| ())).unwrap();
}
