# Design review, 2026-12-23

Range: `4cf149f..2a528d6`, the whole project. The first design review of janus.

Process: limina's `docs/reviews/README.md`. The reviewers and verifiers read code and ran nothing, so each finding is a hypothesis until it is reproduced.

| | Finding | Kind | Severity | Verdict | Outcome |
|---|---|---|---|---|---|
| O1 | TPM2_NV_ReadPublic leaves the index's name out of the cpHash, so any keyed session on it fails | bug | medium | confirmed | fixed in c63012a |
| O2 | The authorization token is optional: a new command can act on an entity without one, and the handle table is not tied to the handler | design-change | medium | confirmed | done in 9bd2e7b: what needs an authorization takes its token, and the command table is held to the specification. Each arm still names its handles by hand; `read_auth` checks their number |
| O3 | A child of an stClear parent is not treated as stClear, so it can be made persistent and its context survives a Restart | mismatch | low | confirmed | fixed in 84cc4a1 |
| O4 | The state and snapshot decoders accept values that later engine invariants assert on | bug | low | confirmed | fixed in 5c2504e, 61e0fa9 and a3c215e |
| O5 | vtpm.md and the README describe types and a status the code does not have | mismatch | low | confirmed | fixed in e0bc3c2; `vtpm.md` in limina |
| O6 | Known departures from the reference are not in REVIEW.md's exceptions list | mismatch | low | partly | fixed in e21e011 |
| O7 | `Platform::self_tests` is a public hook that production never varies | cleanup | low | confirmed | fixed in 2a0cee7 |
| A1 | State, snapshot and saved-context formats have versions but no way to read an older one | design-change | medium | partly | done in 87ba116 and 84cc4a1. A saved context has no version: its bytes are pinned, and a change to them is to be tried as a second layout |
| A2 | Every TPM command runs on the vCPU under the device lock, and the recorded reason for not moving it does not hold | design-change | low | confirmed | measured (limina's `spikes/janus-timing`): 70 ms at the median for an RSA-2048 key, 10 ms for a state write, 150 ms at most on a busy disk. The owner's decision: move it with RSA-3072 |
| A3 | A command whose NV write failed is still answered as success | mismatch | medium | confirmed | fixed in libkrun's `janus_backend.rs`, with `advance_clocks` from the commit that adds this file |
| A4 | "Implemented hash" and "allocated PCR bank" are one list, so adding SHA-384 would quietly create a false bank | design-change | low | partly | the owner's decision: the first step of adding SHA-384 |
| A5 | What authorizes an entity is worked out separately in each handler, which the next policy commands would have to repeat | design-change | low | partly | the owner's decision: with the next policy command |
| A6 | The device rebuilds, hashes and compares the whole NV image after every command | design-change | low | confirmed | done: `fingerprint`, and libkrun's backend keeps that in place of the last state |
| A7 | `Platform::self_tests` lets a production platform skip or fail the self-tests, and only tests use it | cleanup | low | confirmed | fixed in 2a0cee7 |
| A8 | The README, vtpm.md and several comments describe an earlier state of the engine | cleanup | low | confirmed | fixed in e0bc3c2; `vtpm.md` in limina |
| T1 | A state file or snapshot that passes the decoder can still panic the engine on a later guest command | bug | medium | confirmed | fixed in 5c2504e, 61e0fa9, a3c215e and 2d637c2 |
| T2 | The guards that make a policy mean something have no test and no sabotage entry: trial sessions, PolicyCommandCode, PolicyPassword, userWithAuth | mismatch | medium | confirmed | fixed in 37560b4 |
| T3 | Secrets are copied through plain Vecs that are never wiped | mismatch | low | confirmed | fixed in 83dcd30 and e380955 |
| T4 | The clock's save interval has two owners that disagree: janus advertises 2^12 ms and saves every 2^22 ms | mismatch | low | confirmed | fixed in d08d602 |
| T5 | The Authorized token is documented as the only way to reach an entity, but most handlers discard it or act on the bare handle | design-change | medium | confirmed | done in 9bd2e7b, with O2. A trial session is still a flag, which its own test guards |
| T6 | Deliberate differences admitted in code comments are missing from the exceptions list | mismatch | low | confirmed | fixed in e21e011 |
| T7 | The public Platform trait carries a self-test override that production never varies | design-change | low | confirmed | fixed in 2a0cee7 |
| T8 | Documents and comments describe earlier states of the engine | cleanup | low | confirmed | fixed in e0bc3c2 |

## Overall

The overall design does not need to change: bytes in, bytes out, one owned value, no unsafe code, with the lifecycle as a typestate. One structural gap is worth closing, and it has already produced a live bug. What a command does with its handles is stated twice, once in the `cc.rs` table and once by hand in each arm of `Tpm<Running>::execute`. The types do not tie the two together.

I read `tpm.rs`, `session.rs`, `object.rs`, `command.rs`, `cc.rs`, `handle.rs`, `nv.rs`, `context.rs`, `state.rs` and `sequence.rs` in full at 2a528d6. I also read all 27 commit messages, the state and snapshot fuzz targets, and the janus backend in libkrun. Nothing was built or run.

**What holds up**
- **Lifecycle:** no command can reach PCRs or objects before Startup, and failure mode answers before parsing.
- **Handle references:** `Loaded`, `SequenceSlot` and `NvRef` are made only by a lookup in their store.
- **`Authorized`:** it is built only in `Authorization::authorize`. In all 42 command arms, the existing code authorizes every handle that `cc.rs` says needs it.
- **Order of checks:** every arm calls `finish()` before it reads parameters.
- **Secrets:** authorization values and HMACs are compared in constant time.

**Defects fixed in the range, by cause**
1. **Arithmetic outside the range it was written for** (43772cf; the restored reset count in bbf230a). This is REVIEW.md's first pattern. The shape is still allowed: `sequence - o` in `SessionTable::save` trusts a restored value (finding 4).
2. **A loop that depends on the platform** (0ecdbfd). Listed, and closed by `PlatformRng::seeded`.
3. **Lifecycle state that no real TPM is in** (03ab45a; in bbf230a, a refused Startup(STATE) that consumed the orderly state, and a clock kept across an unorderly init). Only the first is in the "fresh state" pattern. The other two are state taken or kept across a transition, which the pattern's wording does not cover.
4. **A checker that did not run** (d155719, b4fc67d; f695b62 is a stale target of the same kind). Listed.
5. **A hand-kept list that must match the implementation** (8ec90ea `TPM_CAP_ALGS`; the framing proof's unwind bound in ec6d266). In no listed pattern. Findings 1 and 2 are the same shape, so it deserves an entry.
6. **A decoded value whose later use assumes more than the decoder checked** (0e60cd7, a saved handle that reached `unreachable!`). In no listed pattern. Finding 4 is the same shape.

**Not covered.** - **Not read in full:** `crypto.rs` (only `from_prime` and nearby tests), `marshal.rs`, `types.rs`, `capability.rs`, `pcr.rs`, `selftest.rs`, `ek.rs`, `hierarchy.rs`, `rc.rs`, `wire.rs`, and most of the test files and the sabotage sweep. The TIS register file was only searched.
- **Reference behaviour:** the TCG reference source was not available here. Claims about it in findings 1 and 3 come from the specification and my knowledge of the reference; for finding 3, janus's own commit message agrees.
- **Runs that would settle findings:** finding 1 needs a `tests/sessions.rs` case sending `TPM2_NV_ReadPublic` under a salted encrypt session. Finding 4 needs unit tests that restore a crafted RSA object and then sign, and that restore a session table with a saved sequence above `next_sequence` and then save a context.
- **Guest clients:** I did not establish which stock clients send NV_ReadPublic with a session. The captured corpus has none that the search could match. The pattern `800[12]........00000169` found no NV_ReadPublic at all, while the same pattern for ReadPublic (`00000173`) found 8.

### O1. TPM2_NV_ReadPublic leaves the index's name out of the cpHash, so any keyed session on it fails

Reviewer: bug, medium. Verifier: **confirmed**, bug, medium.

**Evidence.** src/tpm.rs:1212-1218: the `Cc::NvReadPublic` arm reads one handle, then calls `self.read_auth(&mut cmd, Vec::new())` with no names. src/cc.rs:202 declares the command with `handles: 1, encrypt: true`, so an encrypt session is accepted on it. src/session.rs:674-680: `cp_hash` hashes exactly the names it was given. src/session.rs:886-892: `finish()` then rejects the session's HMAC with BAD_AUTH, or AUTH_FAIL plus a counted failure if the session is bound to a protected entity. Every other arm that reads handles passes a name for each, for example ReadPublic at src/tpm.rs:1317 and NvUndefineSpace at 1134. Tests send this command only without sessions: tests/sessions.rs:1331 uses tag 0x8001 and tests/ek.rs:90 uses NO_SESSIONS.

**Scenario.** A client starts a salted session with AES-CFB and sends TPM2_NV_ReadPublic with that session set to encrypt, to protect the response. By the specification it computes cpHash = H(commandCode || Name(nvIndex) || parameters). janus computes H(commandCode || parameters), so the HMACs differ and the answer is TPM_RC_BAD_AUTH. If the session is bound to a dictionary-attack-protected entity, each correct attempt also counts as a failed one, and three in a row lock the TPM out.

**Recommendation.** Pass `vec![self.nv_name(index)]`. First add a test in tests/sessions.rs that sends the command under a salted encrypt session and checks the response HMAC, and see it fail. Add a sabotage entry. Finding 2 removes the class.

**Verifier.** src/tpm.rs:1212-1218 reads the handle, then calls read_auth with Vec::new(). Authorization::read stores the names unchanged and never checks their number against attributes.handles (src/session.rs:560-670). cp_hash hashes only those names (src/session.rs:674-681). cc.rs:202 has encrypt: true, so an encrypt session is admitted. finish() then checks its HMAC (src/session.rs:886-892) and answers BAD_AUTH, or counts a failure and answers AUTH_FAIL when the session is bound to a protected entity. The default max_tries is 3 (src/session.rs:423), so the lockout consequence follows. I listed all 32 read_auth calls: this is the only arm that reads a handle and passes no name. Every other Vec::new() arm has no handles. The only callers in the tests use no sessions (tests/sessions.rs:1331, tests/ek.rs:90), and no sabotage entry names the command. The one path that escapes is an empty HMAC with an empty key, i.e. an unsalted, unbound session (src/session.rs:726). I did not establish that a measured consumer sends this command with a session, so medium is the ceiling.

### O2. The authorization token is optional: a new command can act on an entity without one, and the handle table is not tied to the handler

Reviewer: design-change, medium. Verifier: **confirmed**, design-change, medium.

**Evidence.** The claim: src/session.rs:5-7 says a handler 'cannot forget the check because it cannot get the entity without it'; vtpm.md:125-127 says the same. The code: the token is dropped and the action takes plain values in NvDefineSpace (src/tpm.rs:1119, 1125-1126), NvUndefineSpace (1137, 1140), NvWrite/NvExtend/NvRead (1169-1202, where `by` is recomputed from the raw handle), DictionaryAttackLockReset (1249, 1252) and DictionaryAttackParameters (1262, 1269). Unseal, Sign, RsaDecrypt and the sequence commands unwrap it at once with `.entity()` (1426, 1499, 1544-1545), and `sign`, `rsa_decrypt` and `sequence_complete` take a bare `Loaded` or `SequenceSlot` (2237-2240, 2297-2300, 2074-2076). `Tpm::object(Loaded)` (1772) gives the whole object, sensitive area included, before authorization. The only backstop is the runtime `assert_eq!(self.checked, self.auth_handles)` in src/session.rs:874, which compares the arm with `auth_handles` in the separate table at src/cc.rs:174-258. Handle count and names are likewise repeated by hand in each arm.

**Scenario.** Someone adds NV_WriteLock and copies a table row with `handles: 2, ..NONE`, forgetting `auth_handles: 1`. If the arm also omits `authorize_*`, `checked` and `auth_handles` are both 0, the assertion passes, and any guest process can lock an index with no authorization. If only one side is wrong, a guest command trips an assertion and takes the worker down. Finding 1 is this gap already realised for the names.

**Recommendation.** For the owner to decide. In two steps: (a) make privileged operations take the token: `NvStore::{define, undefine, write, extend, read}`, `Lockout::{reset, set_parameters}`, `sign`, `rsa_decrypt`, `sequence_complete` and an `unseal`, with `NvAuth` produced by the authorization itself; have only `Authorized<Loaded>` give access to `Object::sensitive`. (b) Derive the names and the number of authorized handles from one typed handle area per command, so the cpHash and the table cannot disagree with the arm. Until then, add a test that sends every implemented command with one more and one fewer handle and session than its table row says. Add 'a hand-kept list that must match the implementation' to REVIEW.md's patterns.

**Verifier.** The token is discarded at src/tpm.rs:1119, 1137, 1169-1181, 1249 and 1262, and those actions take plain values. Unseal, Sign, RsaDecrypt and the sequence commands unwrap it with .entity() (1426, 1499, 1544-1545), and sign, rsa_decrypt and sequence_complete take bare handles. So the claim at src/session.rs:5-7 and vtpm.md:125-127 is not true of these handlers. The backstops are the asserts in authorize() and finish() (src/session.rs:874), which compare the arm only with the cc.rs table. If a row and its arm both omit the authorization, nothing fires. The table's own test checks four TPMA_CC values (src/cc.rs, tpma_cc_matches_the_reference), and TPMA_CC does not encode auth_handles. The scenario concerns a future command: no current command was found to act without authorization. PcrExtend, HierarchyChangeAuth, Create and Load do pass the token on to the action.

**Verifier's recommendation.** The direction is right, with three corrections. (1) NvStore::define and write are also called with no session by provision_ek_certificate (src/tpm.rs:605-615), so the token belongs on a guest-facing wrapper, or that path needs its own owner-side entry. (2) 'Only Authorized<Loaded> reaches Object::sensitive' cannot hold as written: authorize_object needs the authValue to do the check (tpm.rs:1948), StartAuthSession's bind and salt key read it without authorizing the object (tpm.rs:2412), and ContextSave marshals it. Expose the authValue separately and guard only the key and sealed data. (3) The interim test must compare handles and auth_handles for every command with an independent list written from the specification. Varying the count around janus's own row passes in exactly the scenario described, where row and arm are wrong together. Until this is done, correct the claim in session.rs and vtpm.md.

### O3. A child of an stClear parent is not treated as stClear, so it can be made persistent and its context survives a Restart

Reviewer: mismatch, medium. Verifier: **confirmed**, mismatch, low.

**Evidence.** src/tpm.rs:1734 (`evict_control`) and src/tpm.rs:2456 (`context_save`) both ask only `o.public.attributes.st_clear()`, the object's own bit. `Object` (src/object.rs:67-76) records two facts inherited from the parent, `hierarchy` and `qualified_name`, but not this one, and `object::load` (src/object.rs:562-564) drops it. Commit 723cc8c says so: 'An object whose parent is stClear is not treated as stClear itself, as the reference treats it; that predates this change and is left for its own fix.' A case-insensitive search for `st_?clear` over src, tests, harness, README.md and REVIEW.md finds no such fix, and REVIEW.md:40-48 does not list the difference. The same search finds the two uses above. docs/hardening-backlog.md has no entry either, although its TPM section (line 1692) was found by the same kind of search.

**Scenario.** An owner-hierarchy storage primary is created with stClear. A child without stClear is created and loaded under it, then TPM2_EvictControl makes the child persistent. janus answers success, where the reference answers TPM_RC_ATTRIBUTES on handle 2. The key now outlives every reset although its parent was meant to die at the next Startup(CLEAR). A saved context of the child also still loads after a TPM Restart.

**Recommendation.** Store the inherited fact in `Object` (its own bit or its parent's), set when the object is generated or loaded, and use it in both places. This changes the object's marshalled form, so it needs state and snapshot format version 2, with version 1 still readable as src/state.rs:16 promises. Decide it before the next format change so the two share one version. Test EvictControl, and the context after a Restart, for a child and a grandchild.

**Verifier.** src/tpm.rs:1734 and 2456 test only the object's own bit. object::load builds Object from public, sensitive, hierarchy and qualified_name (src/object.rs:562-564). validate_template and validate_public never look at stClear: a search for st_clear in src/object.rs finds nothing, while fixed_parent is found there. So a child without stClear is accepted under an stClear parent, can be made persistent, and is saved as SavedHandle::Object. Commit 723cc8c admits the difference and leaves it for its own fix, and neither REVIEW.md nor the README records it. I lower the severity: no measured consumer is shown to use stClear parents, the caller must hold owner authorization to persist the object, and no secret is exposed. Only a lifetime restriction the key's owner asked for is lost.

**Verifier's recommendation.** Keep the inherited fact on the loaded object, set in create_primary and load, and use it in both places, but the state file need not change. EvictControl refuses such objects, so a persistent object never carries the fact. A saved context already carries it as SavedHandle::StClear, which the integrity check covers, so ContextLoad can restore it from there. Only the snapshot's transient objects need the extra field, so only SNAPSHOT_VERSION moves. Leaving Object's shared marshalled form alone also keeps existing saved contexts and state files readable. Test a child and a grandchild for EvictControl and for a context after a Restart, and add a sabotage entry.

### O4. The state and snapshot decoders accept values that later engine invariants assert on

Reviewer: bug, low. Verifier: **confirmed**, bug, low.

**Evidence.** (1) `Object::read` says it 'checks what every holder of one relies on' (src/object.rs:87-89) but checks only the type match and the ECC scalar. `Object::rsa()` then does `.expect("an RSA object's prime divides its modulus")` (src/object.rs:585). src/context.rs:216-239 shows it: the test reads back an RSA object with a modulus of 0xBB bytes and a prime of 0xEE bytes and unwraps it successfully. (2) `SessionTable::read`, `read_live` and `read_saved` (src/session.rs:1234-1250, 1271-1292) do not require a saved sequence to be below `next_sequence`, and `save` computes `sequence - o` (src/session.rs:296). The frame's digest is a plain SHA-256, not a MAC (src/state.rs:7-9). The fuzz targets do not reach either: state.rs and snapshot.rs only send Startup and GetCapability after restoring.

**Scenario.** A state file with a valid digest holds a persistent RSA object whose prime does not divide its modulus, from an engine bug in another version or an edited file. The VM starts normally. The first TPM2_Sign with that key panics the worker, and it does so on every later boot, instead of the file being refused by name as StateError::Invalid. For the session table, the next ContextSave panics where overflow checks are on; elsewhere it answers TPM_RC_CONTEXT_GAP until the bad slot is flushed or the TPM resets. A guest cannot cause either one: its saved contexts are protected by an HMAC.

**Recommendation.** In `Object::read`, build the RSA key once (`RsaPrivate::from_prime`) and refuse with `Fmt1::Key` if it fails. If that is too slow for each ContextLoad, do it only in the state and snapshot readers. In the session table readers, refuse a saved sequence at or above `next_sequence`. The largest-payload test then needs a real RSA key. Have the two fuzz targets also sign with, and save the context of, whatever they restored.

**Verifier.** Object::read checks the selector and the ECC scalar only (src/object.rs:90-107), and Evicted::read adds only count and handle checks (870-887). Janus::restore and resume do no further check (src/tpm.rs:460-563). Object::rsa() then expects from_prime to succeed (src/object.rs:585), and from_prime returns None when the remainder is not zero (src/crypto.rs:281-284). The largest-payload test does read back an RSA object with a 0xBB modulus and a 0xEE prime (src/context.rs:216-239). For sessions, no reader compares a saved sequence with next_sequence (src/session.rs:1234-1292), and save() computes sequence - o (296). That underflows only when the smallest saved sequence is above next_sequence: a panic with overflow checks, otherwise a huge gap and CONTEXT_GAP. Both fuzz targets send only GetCapability and Startup after restoring. This breaks StateError::Invalid's own contract (src/state.rs:36-37). It needs a file with a correct digest that janus would not have written, so a guest cannot reach it and low is right.

### O5. vtpm.md and the README describe types and a status the code does not have

Reviewer: mismatch, low. Verifier: **confirmed**, mismatch, low.

**Evidence.** docs/design/vtpm.md, 'The Rust discipline': (a) line 128 says HMAC, policy and trial sessions are distinct types, so a policy command on an HMAC session does not compile and a trial session cannot authorize. In the code a trial is `PolicySession.trial: bool` (src/session.rs:121-123), refused by a runtime check (src/session.rs:662-666), and policy commands take a raw `u32` handle that is looked up again with `unreachable!` (src/tpm.rs:2107, 2118, 2192-2196). (b) Lines 122-123 say handles are classified once into `TransientHandle`, `PersistentHandle` and so on; those types do not exist, and `ObjectHandle`, `ContextHandle` and `EntityHandle` carry raw `u32`s (src/handle.rs:102-181). (c) Line 164 claims Miri over the whole test suite; janus's CLAUDE.md limits it to the unit and command tests. (d) Line 3 says 'P0 done, P1 next', while the same document describes the finished device, snapshot and EK certificate. (e) Lines 88-90 say aarch64 builds no ACPI tables and rule out CRB for that reason; libkrun's src/devices/src/acpi.rs:397 (`build_tpm2`) and :501 (`MSFT0101`) build them, and docs/hardening-backlog.md:1695-1697 calls ACPI the default machine. janus README.md:29 says there is no endorsement-key certificate, but `Janus::provision_ek_certificate` exists (src/tpm.rs:596).

**Scenario.** Someone adding PolicyAuthorize trusts the document, assumes the compiler refuses trial or HMAC sessions, and moves or drops the runtime check. Someone planning the CRB work reads that ACPI is unavailable on arm64 and discards the route the backlog recommends.

**Recommendation.** Rewrite those passages to say what is true now. For sessions, choose: either describe the runtime checks, or add a `PolicyRef` made only by the lookup, like `NvRef`, so `policy()` cannot be given another handle. In the README, say that janus holds a certificate and the device's owner issues it. While there, correct three stale comments: src/context.rs:51 ('None can be saved yet'), src/tpm.rs:1615 ('none can exist yet'), and the doc comments attached to the wrong function at src/tpm.rs:178 and 839.

**Verifier.** Each item was checked. (a) vtpm.md:128-130 against PolicySession.trial (src/session.rs:121-123), the runtime refusal in Authorization::read, and policy() taking a raw u32 looked up again by policy_mut with unreachable! (src/tpm.rs:2107, 2192-2197). HMAC and policy sessions are distinct structs, so only the trial and 'does not compile' claims are false. (b) vtpm.md:122-125 names TransientHandle and PersistentHandle; src/handle.rs has enums whose variants carry u32. (c) vtpm.md:120 and 164 say Miri covers everything; janus's CLAUDE.md limits it to --lib and --test commands. (d) vtpm.md:3 still says P1 is next. (e) vtpm.md:88-90 denies ACPI tables on aarch64, while libkrun's src/devices/src/acpi.rs:397 and 501 build the TPM2 table and MSFT0101, and docs/hardening-backlog.md:1695-1697 calls ACPI the default machine. The README's 'No endorsement-key certificate' is out of date beside src/tpm.rs:596. The stale comments are real: src/context.rs:51 (sequences are saved at tpm.rs:2477), tpm.rs:1615, and the misplaced doc comments near tpm.rs:178 and 839. The runtime checks themselves are correct, so only the documents are wrong.

### O6. Known departures from the reference are not in REVIEW.md's exceptions list

Reviewer: mismatch, low. Verifier: **partly**, mismatch, low.

**Evidence.** REVIEW.md says a difference from the reference that is not listed is a mismatch, and lists three (lines 40-48). The code and commit messages record others: a running sequence where a key belongs answers TPM_RC_SEQUENCE before authorization, where the reference answers after it with a code per command (src/tpm.rs:1627-1631); audit sessions are refused with ATTRIBUTES (src/session.rs:635-638); binding a session to an NV index answers TPM_RC_HANDLE as if it were undefined (src/tpm.rs:1783-1784); `load` checks key binding under every parent (src/object.rs:492-495); failure-mode GetCapability differs in two cases (commit 6a96f29).

**Scenario.** A client binds a session to an NV index that exists and is told the handle is invalid. Whoever investigates finds nothing in REVIEW.md or the README's known gaps, and has to work out again whether it is a bug. The next review reports the same differences again.

**Recommendation.** List each one in REVIEW.md with the test that pins it, writing the test where there is none. Add audit sessions and binding to an NV index to the README's known gaps, since a client can meet them.

**Verifier.** REVIEW.md does say an unlisted difference is a mismatch, and it lists only key sizes, the corpus replay and the zeroize hold. Four of the five items are real and unlisted: TPM_RC_SEQUENCE before authorization (src/tpm.rs:1627-1631), audit sessions refused (src/session.rs:635-638), binding to an NV index answering HANDLE (src/tpm.rs:1783-1784), and the two failure-mode GetCapability cases described in commit 6a96f29. The fifth, the key-binding check in load, is not an observable difference: src/object.rs:492-495 explains that under a fixedTPM parent the integrity check has already proved the pair, so a guest cannot see another answer. The sequence case already has one pin (tests/sessions.rs:1130-1132, code 0x103). My search of the integration tests found none for an audit session or an NV bind. The code comments do record most of these, so an investigator would find the reason at the line. What is missing is the list.

**Verifier's recommendation.** List the four observable differences in REVIEW.md, each with its pinning test, and add tests for the audit-session refusal and the NV-index bind. Leave the load check out, since its comment is enough. Name audit sessions and NV-index binding in the README's known gaps.

### O7. `Platform::self_tests` is a public hook that production never varies

Reviewer: cleanup, low. Verifier: **confirmed**, cleanup, low.

**Evidence.** src/lib.rs:73-97: a public trait method and the public enum `SelfTests { Run, Skip, Fail }`, documented as 'A real platform leaves this as it is'. The only production implementor, `impl janus::Platform for Host` in libkrun's src/devices/src/tpm/janus_backend.rs:28-39, does not override it. A search for `self_tests|SelfTests` over libkrun's src and limina's crates finds nothing; the same search in janus finds the overrides in tests/commands.rs:871, tests/every_sequence.rs:23 and 262, and fuzz/src/lib.rs:32.

**Scenario.** Any embedder can ship a TPM that reports its self-tests as passed without running them, and nothing in the build shows it. The trait an embedder must understand is also larger than what the engine needs from a host.

**Recommendation.** Keep the capability, because the fuzzers and walks need it, but put the method and the enum behind a non-default cargo feature that only the tests and the fuzz workspace enable. If it stays public on purpose, record it in REVIEW.md as an exception.

**Verifier.** src/lib.rs:73-97 has the public method and enum, documented as something a real platform leaves alone. The only production implementor (libkrun's src/devices/src/tpm/janus_backend.rs:28-38) does not override it, and a search for self_tests or SelfTests over libkrun's src and limina's crates finds nothing. The overrides are in tests/commands.rs:871, tests/every_sequence.rs:23 and 262, and fuzz/src/lib.rs:32. It was deliberate: commit 6a96f29 models it on the reference's _plat_GetEnabledSelfTest and _plat__SetForceFailureMode, and gives the fuzzing cost of not having it. But REVIEW.md does not record it as an exception. The risk is small: the default is Run, and an embedder has to override it on purpose.

**Verifier's recommendation.** Prefer recording it in REVIEW.md as a deliberate exception, citing the reference's equivalent hooks and the tests that need it. A cargo feature would hide it, but the integration tests are separate crates: plain `cargo test`, the Miri commands and the sabotage sweep would all have to enable the feature, or they would fail to build or skip the failure-mode tests, which is the 'checker that did not run' pattern REVIEW.md warns about. If a feature is chosen, make those tests fail rather than skip without it.

## Ahead

Read-only review of janus at 2a528d6 and its libkrun consumer. Nothing was built or run.

**Holds up**
- The two frames have separate magics, a digest over everything before it, and strict ordering and trailing-byte checks. That makes a loaded state canonical, which the fuzz targets assert as a save-back match.
- A new kind of volatile state has clear places to join: `write_common`/`write_reset` for the snapshot, `state()`/`restore()` for the file.
- Dictionary-attack counters, parameters and the lockout flag are in both formats. The timers are only in the snapshot, by design.
- `state()` changes only when NV would change (`the_state_changes_only_when_nv_would_be_written`), so ordinary commands do not cause file syncs.
- A TPM snapshot that does not resume leaves the suspended session in place: `limina-vmm` maps every restore failure to exit 124 (`crates/limina-vmm/src/krun/mod.rs:945-948`).
- Wire-driven loops have bounds.

**Does not hold up**
- The formats are versioned but cannot evolve: no older version is readable, saved contexts carry no layout marker, and no test pins the bytes.
- Planned work (PolicyAuthorize and Import for measured UKIs, SHA-384, RSA-3072) reaches several places where a second hash, a new session field or a new authorizing entity has no single home.
- In the device, every command runs on the vCPU under the bus lock, although the TIS protocol allows the response to come later. A failed state write is still answered as success.

No finding is high severity: none is a wrong answer to a guest today, except that a failed state-file write is reported as success.

**Not covered.** - **Not settled without a run:** how long RSA key generation and the state-file sync hold a vCPU. Runs that would settle it: time `Janus::execute` for CreatePrimary/Create with RSA-2048 over many seeds in a release build, and `StateFile::write` under disk load.
- **Not checked against source:** the Linux `tpm_tis` polling behaviour. No kernel tree was read; the claim rests on `tis.rs`'s own documentation and on Cardea's driver. The TCG reference sources were not read either.
- **Read only in part:** `src/crypto.rs`, `src/types.rs`, `src/marshal.rs`, `src/object.rs` (template and scheme checks), `src/rc.rs`, `src/handle.rs`, and the test and replay suites.
- **Not reviewed:** correctness of individual response codes, cryptography, and the limina-side EK certificate issuer.
- `third_party/janus` in the krun2 worktree is at b4fc67d, one docs-only commit behind the reviewed head.

### A1. State, snapshot and saved-context formats have versions but no way to read an older one

Reviewer: design-change, medium. Verifier: **partly**, design-change, medium.

**Evidence.** - `src/state.rs:16-17` promises "A change to it is a new version, and an older one stays readable". `unframe_as` (`src/state.rs:85-95`) refuses any version but the current one and returns the body without its version, so `restore` (`src/tpm.rs:460-476`) and `read_lifecycle` (`src/tpm.rs:284`) cannot branch on it.
- The bodies reuse live types' marshalling: `Object` (`src/object.rs:78-85`, "also what a saved context of it carries"), `Session` and `PolicySession` via `wire_struct!` (`src/session.rs:94-143`), and `HashSequence`. One field edit changes the snapshot and the guest-held contexts together; an `Object` or `Public` edit also changes the state file.
- Saved contexts have no layout marker (`src/context.rs:13-15`, `153-171`). The format test says a context "outlives the janus that made it" but seals a bare `u32` (`src/context.rs:260-289`), so no payload layout is pinned there.
- No test holds stored state bytes. Searching `include_bytes|include_str|b"janus(TPM|SNP)|6a616e75` in src, tests, fuzz and harness finds only the magics and the fuzz framing helpers; the same tree's `tests/replay.rs:70-71` does show stored corpus files being read. The tests write and read with the same build.
- libkrun's own snapshot reads versions 8 to 12 (`libkrun/src/vmm/snapshot.rs:78-79`), so an embedded janus blob can outlive a janus change.

**Scenario.** PolicyAuthorize or PolicySigned needs a new field in `PolicySession`, such as an expiry or a cpHash.
- **Version bumped, as the comment says:** a VM suspended by the previous build cannot resume, even though libkrun can still read the outer file. For the state file, a bump makes every existing `tpm.state` an error at start (`JanusBackend::with_state_file`), so the VM does not start.
- **Version not bumped:** old snapshots fail as `Invalid`, no test goes red, and contexts the guest's resource manager holds across the suspend are refused with `TPM_RC_INTEGRITY`.

**Recommendation.** Do this before the next format change:
1. Have `unframe` return the version with the body, and pass it to `restore` and `read_lifecycle`, with an oldest-readable constant as libkrun has.
2. Commit fixture files for state v1 and snapshot v1 (running with key, session, sequence and saved context; after Shutdown(STATE); failure mode), and require every build to load them.
3. Decide how a saved context names its payload layout. A layout byte inside the encrypted payload works for new contexts; the integrity check lets old ones be tried with the v1 layout.
4. Pin the payload bytes of `Object`, `Session` and `HashSequence`, not only the envelope.

**Verifier.** The core holds. src/state.rs:16-17 promises that an older version stays readable, but unframe_as (src/state.rs:85-95) refuses any version but the current one and returns only the body. So restore (src/tpm.rs:460-476) and read_lifecycle (src/tpm.rs:284) cannot branch on a version. Object, Session and PolicySession marshalling is shared by the snapshot and the saved contexts (src/object.rs:66-85, src/session.rs:94-143, src/tpm.rs:2461-2498). No stored state or snapshot bytes exist: a search for janusTPM, janusSNP, include_bytes and include_str finds only the magics and the fuzz framing helpers. libkrun reads outer versions 8 to 12 (src/libkrun/src/vmm/snapshot.rs:78-79, 1582). A bump would make with_state_file return an error for an existing file (janus_backend.rs:114-124).

Two claims are wrong:
- "No payload layout is pinned there" and "no test goes red" are false for the scenario given. the_largest_payloads_are_the_bounds (src/context.rs:216-257), in the same test module, decodes hand-written literal bytes of a full Object and a full policy Session. It requires every byte to be consumed and the length to equal MAX_*_PAYLOAD, so a new PolicySession field turns it red. It is written as a size-bound test, though, so the natural fix is to edit the bytes; it does not tell the author that this breaks a format. It does not cover HashSequence or a snapshot body.
- Nothing is broken today. Version 1 is the only version there has been, so this is preparation for the first format change.

**Verifier's recommendation.** Keep steps 1 to 3. For step 4, turn the literal bytes already in the_largest_payloads_are_the_bounds into named v1 format fixtures for Object and Session, whose failure message says that a change needs a new version, and add one for HashSequence. Only that and the stored state and snapshot files are missing.

### A2. Every TPM command runs on the vCPU under the device lock, and the recorded reason for not moving it does not hold

Reviewer: design-change, medium. Verifier: **confirmed**, design-change, low.

**Evidence.** - `devices/src/tpm/tis.rs:19` "Commands execute synchronously, inside the `tpmGo` write", and `tis.rs:316-329` calls `backend.command` there.
- `devices/src/bus.rs:177-183` holds the device mutex for the whole write, so another vCPU touching any TPM register blocks too.
- `JanusBackend::command` then syncs the file, renames it and syncs the directory (`janus_backend.rs:46-64`, `147-177`).
- RSA generation is an unbounded candidate search (`janus src/crypto.rs:257-269`), and `docs/design/vtpm.md:203-207` plans RSA-3072, "slower prime generation, which costs most in primaries, re-derived on every creation".
- `docs/hardening-backlog.md` (*The TPM's state file is synced on the vCPU that sent the command*) says moving the write off the vCPU "would need the device to answer before the state is durable". It would not: the guest polls (`tis.rs:19-20`), and `dataAvail` can stay clear until the write is done. Cardea waits up to 90 s for it (`cardea crates/tpm/src/tis.rs:67-68`, `284`).

**Scenario.** A guest creates an RSA-3072 primary, or writes NV while the host disk is busy. The vCPU that wrote `tpmGo` is stuck in the host for the whole time: no timer ticks, no scheduling, and a snapshot must wait for it. A second vCPU polling the TPM blocks on the bus mutex. The backlog already names this sync as the candidate for one unexplained stalled reboot.

**Recommendation.** Add an `Executing` phase to `TpmTis`: `tpmGo` hands the command to a worker thread that owns the backend, STS reads `VALID` without `DATA_AVAIL`, and the phase becomes `Completion` when execution and the state write have both finished. Durability before the answer is kept. `save_state` must wait for the worker, or save the command as not yet run. Decide what `commandReady` and a locality seize do during execution. Correct the backlog entry either way. Measure first: `Janus::execute` for RSA creation and `StateFile::write` under disk load, in a release build.

**Verifier.** The mechanism and the wrong rationale both check out. The tpmGo write calls backend.command inline (tis.rs:316-329). Bus::write holds the device mutex across prepare_write (bus.rs:177-183), and TpmTis's BusDevice impl (tis.rs:528) does not override prepare_write, so the whole command runs under the lock on the vCPU. command then runs persist, which does sync_all, rename and a directory sync (janus_backend.rs:49-68, 166-177). The backlog entry (docs/hardening-backlog.md:1727-1734) says moving the write needs an answer before the state is durable. That does not follow: STS can leave DATA_AVAIL clear until the write completes, and Cardea waits up to 90 s for it (cardea crates/tpm/src/tis.rs:67-68, 284).

The severity is lowered for three reasons. Synchronous execution is a documented choice (tis.rs:19). The backlog already tracks the sync cost and says to measure before changing anything. No harm has been measured: the stalled reboot is called "the candidate, not a finding", and RSA-3072 does not exist yet. The size of the stall needs a run: time Janus::execute for RSA-2048 CreatePrimary and Create, and StateFile::write under host disk load, in a release build.

**Verifier's recommendation.** Correct the backlog's reasoning now, because it wrongly rules out the durable design. Measure next. Add the Executing phase and worker only if the numbers justify it, or before RSA-3072 lands. The existing BusWriteAction hook (bus.rs:19-23, 36) can run work outside the device lock, but still on the calling vCPU, so it would fix only the contention between vCPUs.

### A3. A command whose NV write failed is still answered as success

Reviewer: mismatch, medium. Verifier: **confirmed**, mismatch, medium.

**Evidence.** - `janus_backend.rs:145-146` states the rule: "The command's response waits for this, so a guest never sees a write succeed that a crash could undo". `docs/hardening-backlog.md:1733` calls it a rule that forbids losing such a write.
- `janus_backend.rs:153-161` only logs when `file.write` fails, and `command` (`166-177`) returns the success response computed before it.
- `resume` does the same: it returns `Ok(())` after a failed `persist` (`janus_backend.rs:190-197`).
- janus defines `Warn::NvUnavailable` and `Warn::NvRate` (`src/rc.rs:122-125`, `206-209`) but nothing else in `src/` uses them. The search `NvUnavailable|NV_UNAVAILABLE|0x923|NvRate` over janus `src` and the libkrun tpm directory finds only `rc.rs`. The engine has no way to learn that its storage is failing.

**Scenario.** The host volume is full. A guest runs `TPM2_HierarchyChangeAuth`, or persists a key with `EvictControl`, and gets success. The VM stops before a later write succeeds. On the next start the old authorization is back and the key is gone, though the guest recorded both as done. Failed-authorization counts are lost the same way, so the lockout counter goes back at each restart while the disk stays full.

**Recommendation.** Let the device tell the engine that NV is unavailable, and have the engine answer `TPM_RC_NV_UNAVAILABLE` before it runs a command that writes NV (`cc.attributes().nv` already marks most of them). Once a write has failed, retry the pending state before each such command and refuse while it still fails. The first failing command can also be answered with that code, since its state is retried later. `resume` should return the write error. Test with a state path that cannot be written, and add a sabotage entry.

**Verifier.** The rule at janus_backend.rs:145-146 says a guest never sees a write succeed that a crash could undo. persist() only logs a failed write (153-161), and command() returns the success response computed earlier (169-176). resume() returns Ok after a failed persist (190-197). NvUnavailable and NvRate appear only in src/rc.rs:122-125 and 206-209; the search covered janus src and the libkrun tpm directory. No backend test makes a write fail: its five tests cover carrying state, resuming, two certificate cases and a damaged file.

The comment at 154-156 shows the author knew of the case ("all the device can do is say, loudly"). It is not recorded as an exception, and it contradicts the rule above it and docs/hardening-backlog.md:1732-1733.

One mitigation is that `written` is not updated on failure, so every later command retries. Loss needs the VM to stop while the disk is still failing.

**Verifier's recommendation.** The goal is right, but two parts of the proposal need changing.
- Do not answer NV_UNAVAILABLE for the first failing command while its effect stays in memory. The guest would think HierarchyChangeAuth failed while the new authorization is live, and is later persisted. Undo the command first, for example by resuming a snapshot taken before an NV-writing command, or have the engine commit only after the device has stored the state.
- Do not gate on cc.attributes().nv alone. It includes PcrExtend, Startup, Shutdown and SelfTest (src/cc.rs:211-212, 262), so a full disk would break measured boot. It also misses NV changes from other commands, such as a failed authorization of a protected key and a ContextSave that clears the orderly state. Refuse where the reference checks NV availability, including before a dictionary-attack-protected authorization.

resume should write the state before replacing self.tpm, because the trait promises that an error leaves the backend as it was.

### A4. "Implemented hash" and "allocated PCR bank" are one list, so adding SHA-384 would quietly create a false bank

Reviewer: design-change, medium. Verifier: **partly**, design-change, low.

**Evidence.** - `docs/design/vtpm.md:64` says the PCR allocation "is part of the persisted state, so a bank can be added later without a new identity". It is not: `Janus::state` (`src/tpm.rs:429-456`) writes no allocation, and `Pcrs::save` (`src/pcr.rs:282-287`) writes a counter and 24 unlabelled digests.
- `TPM_CAP_PCRS` reports one full bank per entry of `HASHES` (`src/capability.rs:227-233`).
- `Pcrs::read` and `Pcrs::digest` never look at the selection's hash (`src/pcr.rs:221-232`, `261-276`), and `Pcrs::extend` stores whatever digest type it is given into the SHA-256 slot (`src/pcr.rs:252-257`).
- `PolicySession.digest` is `[u8; 32]` and `extend` uses `copy_from_slice` (`src/session.rs:124`, `147-152`), which panics on a 48-byte digest.
- vtpm.md:207-209 plans "P-384 with SHA-384 ... still one PCR bank, SHA-256".

**Scenario.** Someone adds `Hash::Sha384` to the enum and to `HASHES`. The compiler forces edits to the matches in `alg.rs` and one pattern in `Pcrs::reset`, but not the places above.
- The TPM then advertises a SHA-384 bank. Firmware that extends every active bank sends a SHA-384 digest, which overwrites the SHA-256 PCR with a 48-byte value. Every measured-boot policy fails, and the saved PCRs no longer read back.
- A guest that starts a SHA-384 policy session and runs any policy command panics the worker.

**Recommendation.** Before adding a hash:
- Give an allocated bank its own type, separate from `Hash`, and make `TPM_CAP_PCRS`, PCR selection, read and extend use it. An unallocated bank selects nothing and ignores extends.
- Make `PolicySession.digest` a `Digest`, so its length follows the session's hash.
- Persist the allocation in the next state version, or correct vtpm.md to say that v1 implies SHA-256 only.

**Verifier.** The code reading is right:
- TPM_CAP_PCRS lists one full bank per entry of HASHES (src/capability.rs:227-233).
- Pcrs::read and Pcrs::digest ignore the selection's hash (src/pcr.rs:221-232, 261-276).
- Pcrs::extend stores whichever digest type it is given (252-257).
- PolicySession::extend would panic in copy_from_slice on a 48-byte digest (src/session.rs:124, 147-152).
- Janus::state writes no allocation (src/tpm.rs:429-456), so docs/design/vtpm.md:64 is false today.

The headline, that a false bank would appear "quietly", is refuted. The corpus replay's compare_capability requires the PCR allocation to hold exactly one bank (`u32_at(ours, 15) == 1`, tests/replay.rs:711-731), and the captured guests query TPM_CAP_PCRS. Adding Sha384 to HASHES therefore turns the replay red. The comment at src/pcr.rs:250-251 and vtpm.md:207-209 also tell the author that unallocated digests must be ignored and that there stays one bank.

The policy-digest panic and the overwrite in extend have no such witness that I found. All of it depends on an algorithm listed under "Later", so nothing is wrong at run time now.

**Verifier's recommendation.** Correct vtpm.md:64 now: format v1 implies one SHA-256 bank and stores no allocation. Making PolicySession.digest a Digest is a small change worth doing at any time. Do the separate bank type as the first step of the SHA-384 work, not before.

### A5. What authorizes an entity is worked out separately in each handler, which the next policy commands would have to repeat

Reviewer: design-change, medium. Verifier: **partly**, design-change, low.

**Evidence.** - `EntityAuth` is built in six places in `src/tpm.rs`: 1073 (PCR), 1279 (CreatePrimary's hierarchy), 1678 (NV), 1703 (hierarchy), 1949 (object), 2055 (sequence). StartAuthSession derives the name, value and lockout class again for its bind entity (`src/tpm.rs:2407-2431`).
- There is no function that authorizes an `EntityHandle`, and NV indexes are refused there: "Binding a session to an NV index is not implemented" (`src/tpm.rs:1783-1784`).
- `Tpm<Running>::execute` is one function of about 610 lines (`src/tpm.rs:957-1571`), and the read-auth/finish prologue appears 32 times in the file.
- The `Authorized` token is dropped on the NV paths (`src/tpm.rs:1119`, `1137`, `1171`, `1179`). `NvStore` takes a plain `bool` or `NvAuth` instead (`src/nv.rs:207`, `264`, `297`, `343`), and `self.object(l)` needs no token. `docs/design/vtpm.md:125-127` says a handler "cannot obtain the object otherwise".
- `selftest::families` ends in `_ => &[Hash, Aes]` (`src/selftest.rs:125-136`), so a new command that uses an asymmetric key is not tested first unless someone remembers it.

**Scenario.** Signed PCR policies and Import arrive with measured UKIs (`docs/design/vtpm.md:190-191`). PolicySecret must authorize any entity: hierarchy, PCR, object or NV index. Its author has to write a seventh copy of the rules on noDA, userWithAuth and the authValue. If the lockout class is wrong in that copy, password guesses through PolicySecret do not count toward lockout. A new command that verifies or decrypts with an RSA or ECC key and is not added to `families` runs before its known-answer test.

**Recommendation.** Three steps, each useful alone:
1. One `entity_auth(EntityHandle, role)` that returns the name, authValue, policy and lockout class for every kind, NV included. Use it from all handlers and from bind.
2. Make `NvStore`'s access methods take the `Authorized` value, so vtpm.md's claim is true for NV.
3. Move the arms of `execute` into per-area handler modules (objects, NV, policy, sequences) behind one shared prologue, and make `families` an exhaustive match.

**Verifier.** These parts hold:
- EntityAuth is built at the six cited places, and StartAuthSession derives name, value and lockout class again (src/tpm.rs:2407-2431).
- No function authorizes an EntityHandle. Binding to an NV index is refused (1783-1784), and REVIEW.md does not list that as an exception.
- The read_auth prologue appears 32 times, and execute runs from line 957 to 1571.
- The NV and provision paths drop the Authorized token (1119, 1137, 1171, 1179), and NvStore takes a bool or an NvAuth (src/nv.rs:207, 264, 297, 343). vtpm.md's claim that a handler cannot obtain the object otherwise is therefore untrue for NV, and self.object(l) needs no token.
- selftest::families ends in a wildcard (src/selftest.rs:135).

The title overstates it. Four of the six places are already shared helpers, one per kind: authorize_nv (1663), authorize_hierarchy (1696), authorize_object (1938) and authorize_sequence (2048). Each sets the lockout class for its kind. Only PCR and CreatePrimary build it inline, and both are trivially exempt. PolicySecret's author would dispatch over the existing helpers, not write a seventh copy of the noDA and userWithAuth rules, so the lockout-bypass scenario is much less likely than described. No current handler was shown to skip a check.

**Verifier's recommendation.** Take the cheap parts now: make families an exhaustive match, and pass the Authorized value into NvStore's access methods so vtpm.md holds. When PolicySecret is written, add one dispatcher over EntityHandle that calls the existing helpers, and let bind use the same source. Splitting execute into modules is a matter of taste and need not be tied to this. Record the refused NV bind in REVIEW.md or implement it.

### A6. The device rebuilds, hashes and compares the whole NV image after every command

Reviewer: design-change, low. Verifier: **confirmed**, design-change, low.

**Evidence.** - `JanusBackend::command` always calls `persist` (`janus_backend.rs:166-177`), which calls `Janus::state()` and compares the result with the last write (`147-152`).
- `state()` marshals every seed, persistent object and NV index into a growing `Writer`, then copies the body into a frame and hashes it with SHA-256 (`janus src/tpm.rs:412-457`, `src/state.rs:75-83`). NV alone can be 64 indexes of 2048 bytes (`src/nv.rs:23-27`).
- `StateFile.written` keeps a second copy of the image, seeds included, in a plain `Vec<u8>` (`janus_backend.rs:41-44`), and `snapshot()` copies out of the `Zeroizing` buffer (`183-185`). janus's own rule is that secrets are zeroized (`CLAUDE.md`, *Secrets are zeroized*).

**Scenario.** Each GetRandom, PCR_Read or ContextSave from the guest's resource manager marshals and hashes up to about 128 KiB on the vCPU to learn that nothing changed. The cost grows with NV use, and each pass leaves copies of the primary seeds in freed memory.

**Recommendation.** Have janus report whether NV changed, for example a generation number bumped where persistent state is mutated, and call `state()` only then. Keep today's byte comparison as a debug assertion or test that the number never misses a change. The device then needs only the last written generation, not a second copy of the secrets. This is also the natural place for a "write pending" flag when a write fails.

**Verifier.** command() always calls persist() (janus_backend.rs:166-177). With a state file, persist() calls Janus::state() and compares the whole image (147-152). state() marshals everything and hashes it in frame_as (src/tpm.rs:412-457, src/state.rs:75-83). Writer is a plain growing Vec with no zeroizing (src/wire.rs:174-182), and the seeds are written first (src/tpm.rs:430), so each reallocation can leave a copy in freed memory. StateFile.written is a plain Vec<u8> holding the image (janus_backend.rs:41-44), and snapshot() copies out of the Zeroizing buffer (183-185). That departs from the "Secrets are zeroized" rule in janus's CLAUDE.md.

The limits are that a TPM without a state file returns early, and that 128 KiB is the ceiling for 64 indexes of 2048 bytes; an ordinary guest holds far less. The cost was not measured.

**Verifier's recommendation.** Separate the two problems. The secret copies are a small fix with no design change: make Writer zeroize its buffer when it grows and drops (or marshal state into a presized Zeroizing buffer), and keep only the last written frame's trailing SHA-256 digest (src/state.rs:80-81) in place of `written`. A generation counter adds a new risk, since one missed bump silently loses a write, so add it only if measurement shows the marshalling matters, and with the proposed cross-check.

### A7. `Platform::self_tests` lets a production platform skip or fail the self-tests, and only tests use it

Reviewer: cleanup, low. Verifier: **confirmed**, cleanup, low.

**Evidence.** - `src/lib.rs:73-92` adds a public trait method and a public `SelfTests` enum. The documentation says "A real platform leaves this as it is" and "For tests and fuzzers".
- Overrides exist only in `tests/commands.rs:871`, `tests/every_sequence.rs:23` and `262`, and `fuzz/src/lib.rs:32`. Searching `self_tests|SelfTests` in libkrun's `src` and limina's `crates` finds nothing; the control search `fill_random` does find libkrun's `Platform` implementation.

**Scenario.** The public API of a security component offers a way to count the known-answer tests as passed without running them. A future platform implementation, or a test helper copied into one, could return `Skip`, and the TPM would report tested cryptography that never ran.

**Recommendation.** Move the hook out of `Platform` and behind a non-default cargo feature that the integration tests and the fuzz workspace enable, so a shipped build cannot name `Skip`. Otherwise record it in `REVIEW.md` as a deliberate exception.

**Verifier.** Platform::self_tests and the public SelfTests enum are at src/lib.rs:73-92, documented as something a real platform leaves alone. The only overrides are tests/commands.rs:871, tests/every_sequence.rs:23 and 262, and fuzz/src/lib.rs:32. libkrun's src and limina's crates have none, while the control search for fill_random finds libkrun's implementation (janus_backend.rs:29). REVIEW.md's exceptions do not list it. This is the test-only public knob that docs/reviews/README.md asks reviewers to look for. Production is not affected: the default is Run, and a sabotage entry guards the Run arm (harness/sabotage/sweep.py:614-615).

**Verifier's recommendation.** Recording it in REVIEW.md as a deliberate exception, citing the reference's _plat_GetEnabledSelfTest and _plat__SetForceFailureMode, is a reasonable outcome. If a feature gate is used instead, make sure a plain `cargo test`, the Miri commands and the sabotage sweep still build the tests that need it. A required-features gate would silently skip them, which docs/disciplines.md warns about.

### A8. The README, vtpm.md and several comments describe an earlier state of the engine

Reviewer: cleanup, low. Verifier: **confirmed**, cleanup, low.

**Evidence.** - `README.md:29` lists "No endorsement-key certificate" as a gap; `provision_ek_certificate` exists (`src/tpm.rs:596`) and limina uses it.
- `docs/design/vtpm.md:3` says "P0 done ... P1 next". Its architecture section (from line 88) says libkrun's aarch64 builds no ACPI tables, but `devices/src/acpi.rs:397` is `build_tpm2`, and the backlog's TPM section says the ACPI machine is the default. Line 107 calls the reset action "later", while the Decisions section describes it as present.
- `src/tpm.rs:1615` says of persistent handles "none can exist yet"; `src/context.rs:51` says of sequences "None can be saved yet", but `context_save` saves them (`src/tpm.rs:2469-2486`); `src/capability.rs:73-74` says the engine has no contexts or NV yet.
- Doc comments sit on the wrong item: `src/tpm.rs:178-180` ("Advances `Clock`" above `time`), `src/tpm.rs:839-841` (the handle-name comment above `provision_handle`), and `src/capability.rs:73-76` (the table's comment above `fixed`).

**Scenario.** Someone planning the next step reads vtpm.md and rules out a CRB device because "libkrun builds no ACPI tables", although the backlog names ACPI with CRB as the route for Debian guests. A README reader concludes the TPM carries no certificate.

**Recommendation.** Rewrite vtpm.md's status, device and limina paragraphs to what is true now. Drop the README's Identity gap, and add `PolicyOR`, `PolicyAuthorizeNV` and `EventSequenceComplete` to its missing commands. Fix or move the comments listed.

**Verifier.** Each cited line was checked:
- README.md:29 says there is no EK certificate, but provision_ek_certificate exists (src/tpm.rs:596) and the backend uses it (janus_backend.rs:78-92).
- docs/design/vtpm.md:3 says P0 done and P1 next, while the device, state file and snapshot support exist. Its Architecture section says aarch64 builds no ACPI tables, but acpi.rs:397 is build_tpm2 (called at 235), and the backlog calls the ACPI machine the default (docs/hardening-backlog.md:1695-1697). It calls the reset action "later", while its own Decisions section and the backlog (332-333) describe it as present.
- src/tpm.rs:1615 says no persistent handle can exist, yet lines 1634-1647 resolve them.
- src/context.rs:51 says no sequence can be saved, but context_save saves them (src/tpm.rs:2469-2486).
- src/capability.rs:73-74 says the engine has no contexts or NV yet.
- The misplaced doc comments at src/tpm.rs:178-180, src/tpm.rs:839-841 and src/capability.rs:73-76 are as described.
- PolicyOR, PolicyAuthorizeNV and EventSequenceComplete are not in src/cc.rs and are not named in the README. This is only an incomplete list, since the README does say how any unimplemented command answers.

**Verifier's recommendation.** As proposed. In the README, replace the Identity gap instead of only dropping it: janus holds and serves an EK certificate, but the embedder must issue it through provision_ek_certificate, and without that the TPM has none.

## Tenets

Read-only review of janus at 2a528d6. I read all of src except rc.rs, the sabotage sweep, the fuzz targets, the relevant tests and the libkrun janus backend. I ran nothing.

What holds up:
- **No unsafe and no mutable globals.** `unsafe_code = "forbid"` is set. The only static is the immutable empty AuthValue (src/tpm.rs:890).
- **No guest-reachable panic found from a command buffer.** I traced each expect/assert/unreachable in dispatch. Every command marked `encrypt` answers with a TPM2B first. Commands that could flush a session named in their own area refuse sessions. Free slots are checked before insert. The RSA `from_prime` expects are covered by Load, or by the engine generating the key.
- **Guest-driven work is bounded.** Lists, NV sizes, sessions and the exponent trial division all have limits. The RSA blinding loop draws from a per-operation generator.
- **The three recorded exceptions are true.** `test_parms_accepts_what_janus_implements` does check RSA-1024, RSA-3072 and two other curves. Its name and the entry's "every curve but P-256" claim slightly more than the two curves tested. The root Cargo.lock holds zeroize at 1.9.1; fuzz/Cargo.lock and limina's lock have 1.9.2, which does not affect Kani.
- **The defect history in REVIEW.md** matches the commits it names, for the ones I read (0ecdbfd, 03ab45a).

What does not hold up:
- The state-file and snapshot decoders accept bodies that later panic the engine.
- The policy guards that stop a trial session or another command's policy have no test and no sabotage entry.
- Secrets pass through plain Vecs.
- The clock-save interval has two owners that disagree by a factor of 1024.
- The Authorized token is not what most handlers actually require.
- The exceptions list omits several differences that code comments admit to.

**Not covered.** - Nothing was run. Each finding names the run that would settle it.
- src/rc.rs was not read. tests/replay.rs, tests/every_sequence.rs, tests/ek.rs and the TIS register file (tis.rs) were read only in part.
- The TCG reference source, the specification and libtpms were not at hand. Order-of-check claims in comments ("the reference's order") were checked only against each other, the tests and the corpus, not against the reference.
- Inside the rsa, p256, crypto-primes and sha2 crates, zeroization and panics were not examined.
- krun2's third_party/janus checkout is at b4fc67d, one docs-only commit behind the reviewed head.
- Timing side channels were not assessed beyond the comparisons named in the findings.

### T1. A state file or snapshot that passes the decoder can still panic the engine on a later guest command

Reviewer: bug, medium. Verifier: **confirmed**, bug, medium.

**Evidence.** The decoder checks less than later code relies on, in three places.
(1) src/object.rs:87-106: `Object::read` says it checks "what every holder of one relies on". It checks the type match and the ECC scalar, but not that an RSA prime divides its modulus. src/object.rs:575-585: `Object::rsa()` then does `key.expect("an RSA object's prime divides its modulus")`.
(2) src/nv.rs:400-419: `NvStore::load` checks only that the index type is known. `define` requires an extend index to be digest-sized (src/nv.rs:226-232). `extend` slices `&zeros[..index.data.len()]` from a 32-byte array and calls `copy_from_slice(new)` (src/nv.rs:333-337), so any size but 32 panics.
(3) src/session.rs:1271-1293 and 1234-1250: saved sequences are not checked against `next_sequence`. src/session.rs:296 computes `sequence - o`, which underflows when a saved sequence is newer.
The frame digest is an unkeyed SHA-256 (src/state.rs:7-9), so any writer can produce a valid one. The `state` and `snapshot` fuzz targets send only Startup and GetCapability after a restore (fuzz/fuzz_targets/state.rs, snapshot.rs), so none of the three is reachable by them.
docs/disciplines.md: "A guest, a disk, a snapshot file or another process never takes us down: its input is checked and refused by name."

**Scenario.** A tpm.state whose body defines an extend index with dataSize 8 (attributes 0x46, a correct SHA-256 over the frame) is accepted by `Janus::restore`. The guest later sends TPM2_NV_Extend to it, `copy_from_slice` gets 32 bytes for 8, and the worker panics inside the tpmGo write. A persistent RSA object with a wrong prime does the same at the first TPM2_Sign. In a build with overflow checks, a saved session sequence above `next_sequence` panics at the next session ContextSave. Without them the subtraction wraps, and every session ContextSave answers CONTEXT_GAP. This needs someone who can write the VM's files, or an engine bug that writes such a state. It is a robustness gap, not a guest escape.

**Recommendation.** Make the decoders establish the same invariants as the constructors. Call `RsaPrivate::from_prime` in `Object::read` for RSA. Share the extend-size rule between `define` and `load`, ideally by making NvIndex data for the extend type a digest. Refuse a saved sequence >= next_sequence, and duplicates. Write the failing tests first: restore, then NV_Extend, Sign and ContextSave. Add sabotage entries. Extend the state and snapshot fuzz targets to run a record stream (`run_records`) after an accepted restore.

**Verifier.** All three gaps trace through at head 2a528d6. (1) `Object::read` (src/object.rs:90-106) checks only the type match and the ECC scalar. `rsa()` (src/object.rs:577-589) expects `RsaPrivate::from_prime`, which returns None for wrong lengths or a prime that does not divide the modulus (src/crypto.rs:274-292). `load()` makes that check; the decoder does not. (2) `NvStore::load` (src/nv.rs:400-419) checks only the kind and the order. `extend` (src/nv.rs:325-341) copies a 32-byte digest into `index.data` of dataSize bytes, so any other size panics, and a size above 32 also panics on the zeros slice. (3) `read_saved` and both table readers (src/session.rs:1234-1293) accept any sequence, and `sequence - o` at src/session.rs:296 underflows. That panics with overflow checks; without them it wraps to a permanent CONTEXT_GAP. limina's Cargo.toml and libkrun's release profile do not turn overflow checks on for release. The state and snapshot fuzz targets send only GetCapability, Startup and _TPM_Init after a restore, so they reach none of it. No test or recorded exception covers it. It contradicts src/state.rs, where `Invalid` means a body this engine could not have saved, and docs/disciplines.md, which names the snapshot file as untrusted input. The limit on severity is that only someone who can write the VM's host files, or an engine bug, can produce such a file, and it takes down only that VM.

**Verifier's recommendation.** The reviewer's fix is right. Note that `Object::read` also serves `duplicate()` and every ContextLoad, so an RSA check there adds the cost of rebuilding the key to those paths. Putting the check in a constructor shared by `load` and the state decoders avoids that. Saved sequences must be below `next_sequence`; refusing duplicates is optional, since they cannot cause a panic.

### T2. The guards that make a policy mean something have no test and no sabotage entry: trial sessions, PolicyCommandCode, PolicyPassword, userWithAuth

Reviewer: mismatch, medium. Verifier: **confirmed**, mismatch, medium.

**Evidence.** Each guard exists in the code, but nothing pins it.
- Trial sessions refused for authorization: src/session.rs:661-667.
- The authorizing command must match PolicyCommandCode: src/session.rs:839-841.
- PolicyPassword compares the password: src/session.rs:842-849.
- An object's authValue is usable only with userWithAuth: src/tpm.rs:1954 into src/session.rs:772-774 and 815-817.
- Lockout of a bound session that authorizes a handle: src/session.rs:792-794. The sweep covers only the twin in `finish` (sweep.py:605-610).
Searches:
- `trial|p.command_code|password_needed|user_with_auth|policy.is_empty` in harness/sabotage/sweep.py: 0 hits. Control: `pcr_counter`, 2 hits.
- `0x18c|PolicyPassword` in tests, fuzz and the sweep: 0 hits.
- `0x9A4` (POLICY_CC on session 1) in tests: 0 hits. Control: `0x99D` (POLICY_FAIL), one hit at tests/sessions.rs:701.
- `0x12F` (AUTH_UNAVAILABLE) appears once, for an NV index (tests/sessions.rs:1427), never for an object.
- The only trial session in the tests just computes a digest (tests/sessions.rs:671-674).
- tests/commands.rs:539-550 tests setting a command code, not enforcing it.
CLAUDE.md: "A new guard gets an entry; an entry that survives is a hole."

**Scenario.** A refactor of `Authorization::read` drops the trial check. Every test and sabotage entry stays green. A guest then starts a trial session and sends PolicyPCR with the expected digest of its choice, which a trial session accepts unchecked (src/tpm.rs:2131-2137). `pcr_counter` stays unset, so the session authorizes Unseal of a secret sealed only to PCRs. The PCR binding is gone and nothing reports it.

**Recommendation.** Add session tests that expect the reference codes for:
- Unseal under a trial session (ATTRIBUTES on the session).
- Unseal under a policy with PolicyCommandCode naming another command (POLICY_CC).
- PolicyPassword with the right and the wrong password.
- A password on an object without userWithAuth (AUTH_UNAVAILABLE).
- A bound session in lockout that authorizes a handle.
Add one sabotage entry for each. Confirm with `harness/sabotage/sweep.py` that they are RED.

**Verifier.** The guards are at the cited lines (src/session.rs:661-667, 792-794, 839-849; src/tpm.rs:1954). In tests, the only trial session computes a digest (tests/sessions.rs:671-674). PolicyCommandCode is only set and read back (tests/commands.rs:535-551). No test or fuzz file contains 0x18C, PolicyPassword or 0x9A4, and 0x12F appears once, for an NV index (tests/sessions.rs:1427). The control 0x99D is found at tests/sessions.rs:701. The bound-session lockout test uses only GetRandom, which authorizes nothing (tests/sessions.rs:488-515), so it exercises the check in `finish` and not the one at session.rs:792; the sweep entry likewise targets only `finish`. The trial scenario holds: a trial session takes the caller's expected digest unchecked and leaves `pcr_counter` unset (src/tpm.rs:2131-2155), so without the check at 661 it would satisfy a PCR-only policy. One correction: the password-path `value_available` check in session.rs:772 is itself pinned, through the NV index test. What is unpinned is the object side (src/tpm.rs:1954) and the HMAC-session path (session.rs:815-817). The guards are correct today; the gap is in tests and sabotage entries, against CLAUDE.md's 'A new guard gets an entry'.

### T3. Secrets are copied through plain Vecs that are never wiped

Reviewer: mismatch, medium. Verifier: **confirmed**, mismatch, low.

**Evidence.** CLAUDE.md: "every type holding key material zeroizes on drop". These places hold secrets in unwiped memory.
- src/session.rs:775 and 843: the presented plaintext password is copied with `.to_vec()`.
- src/session.rs:873 and 894-911: `finish` returns the decrypted parameters as a `Vec<u8>`. That is the new authValue in HierarchyChangeAuth and the sealed data in Create.
- src/tpm.rs:1437-1439 and src/session.rs:923-947: Unseal's plaintext travels in a plain Writer and Vec.
- src/marshal.rs:132-137: `Tpm2b::write` marshals into an inner Writer and drops its Vec. `object::wrap` uses it for the whole sensitive area (src/object.rs:448-450). Only the outer copy is Zeroizing.
- src/crypto.rs:125-139: `Drbg.context` is a plain Vec. `create_primary` puts `sensitive.data` in it (src/object.rs:321-322).
- src/wire.rs:173-177: `Writer` derives Debug and does not zeroize. `Janus::state` and `snapshot` build every seed in one (src/tpm.rs:429 and 527), and each growth of the Vec leaves an old copy behind.
- src/session.rs:810 compares `H(name || authValue)` with `==`, not in constant time.
In the consumer, libkrun src/devices/src/tpm/janus_backend.rs:183-185 turns the Zeroizing snapshot back into a plain Vec, and StateFile.written (line 43) keeps the whole state in one.

**Scenario.** A guest creates a sealed disk key through an encrypted session. The key is wiped in its `Secret`. The decrypted parameter Vec and the inner TPM2B Vec are freed with the key still in them. It stays in the worker's heap and can end up in a core dump, a crash report or swap, long after the command.

**Recommendation.** Give secret-bearing output its own writer: wipe the buffer on growth and on drop, and drop the Debug derive. Return `Zeroizing<Vec<u8>>` from `finish`, and carry response parameters the same way. Make `Drbg.context` Zeroizing. Pass `hmac.as_slice()` directly instead of copying it. Compare the bound identity with `subtle`. Treat the libkrun copies as the same fix on the device side.

**Verifier.** The unwiped copies are there: src/session.rs:775 and 843 (`presented`), `finish` returning `Vec<u8>` with the decrypted parameter (873, 894-911), Unseal's `out` Writer (src/tpm.rs:1437-1439), `Tpm2b::write`'s inner Vec (src/marshal.rs:132-137, used by `object::wrap`), `Drbg.context` holding `sensitive.data` (src/crypto.rs:125-139, src/object.rs:321-322), and Writer's growth and Debug derive (src/wire.rs:173). session.rs:810 compares with `==`. In libkrun, janus_backend.rs keeps `written: Vec<u8>` and returns `snapshot().to_vec()`. `Drbg` and `Writer` hold key material, so CLAUDE.md's zeroize rule is broken as written. Severity is lower than claimed because the scenario gives an attacker little new. The same worker heap always holds the live seeds, the state file holds them in plaintext by decision (docs/design/vtpm.md, 'Plain per-VM state file in v1' and 'What it buys'), and libkrun's `written` buffer holds them for the whole run. A core dump therefore already exposes everything sealed. No practical timing attack was shown for the bound-identity digest comparison.

### T4. The clock's save interval has two owners that disagree: janus advertises 2^12 ms and saves every 2^22 ms

Reviewer: mismatch, medium. Verifier: **confirmed**, mismatch, low.

**Evidence.** - src/capability.rs:105: `(0x119, 1 << 12), // CLOCK_UPDATE`.
- src/tpm.rs:174-175: `CLOCK_SAVE_INTERVAL: u64 = 1 << 22`, commented as `NV_CLOCK_UPDATE_INTERVAL`.
- The replay compares property 0x119 with swtpm: it is not in the VENDOR list at tests/replay.rs:736-740. swtpm answers 0x1000 (tests/corpus/06-pkcs11.jsonl:280 and 08-openssl.jsonl:2). So the advertised value is pinned to the oracle.
- The real interval is pinned separately at 2^22 by tests/commands.rs:619 and 1080-1083.
- No code or test relates the two values, and REVIEW.md lists no exception.
- Other limits are also typed twice in the same table. 0x117 and 0x12C repeat nv::MAX_NV_INDEX_SIZE and MAX_NV_BUFFER_SIZE. 0x10D repeats MAX_BUFFER. TPM_GENERATED_VALUE is defined at src/tpm.rs:919 and src/sequence.rs:151.

**Scenario.** A client reads TPM_PT_CLOCK_UPDATE as 4096 ms and concludes that a power loss sets Clock back by at most about 4 seconds, or that `safe` returns within 4 seconds of an unorderly Startup. After the worker is killed, Clock can go back by up to about 70 minutes, and `safe` stays clear until Clock crosses the next 2^22 ms boundary, again up to 70 minutes.

**Recommendation.** Define the interval once and derive the capability entry from it. Then choose the value deliberately. 2^12 matches swtpm, but each crossing makes the device write and fsync the state file on the vCPU when a command arrives. If 2^22 stays for that reason, report 2^22, and record the difference from swtpm in REVIEW.md with a test. Use the existing constants for 0x10D, 0x117 and 0x12C, and keep one TPM_GENERATED_VALUE.

**Verifier.** src/capability.rs:105 advertises 1<<12 and src/tpm.rs:174-175 saves at 1<<22. Property 0x119 is not in the replay's VENDOR list (tests/replay.rs:736-740), and swtpm answers 0x1000 in the corpus. The 2^22 interval is pinned by tests/commands.rs:619 and 1080-1083. REVIEW.md records no exception. The vendored TCG reference settles which value is right: `NV_CLOCK_UPDATE_INTERVAL` is 22 (third_party/tcg-tpm TPMCmd/TpmConfiguration/TpmConfiguration/TpmProfile_Misc.h:38), and the property is derived from it as `1 << NV_CLOCK_UPDATE_INTERVAL` (TPMCmd/tpm/src/support/PropertyCap.c:165). So janus's save interval matches the reference and only the advertised value is wrong, copied from swtpm's build. The duplicated constants are also real (0x10D, 0x117, 0x12C; TPM_GENERATED_VALUE at src/tpm.rs:919 and src/sequence.rs:151). Severity is low: no command janus implements makes a policy depend on Clock or attests to it, and no measured consumer was shown to act on property 0x119.

**Verifier's recommendation.** Keep 2^22, the reference's value, and derive property 0x119 from the one constant, as the reference does. Move 0x119 into the replay's VENDOR list, or that comparison will fail, and record the difference from swtpm in REVIEW.md with a test that the property equals the interval. Do not lower the interval to 2^12: it would add a synced state-file write to command handling about every 4 s of use. Use the existing constants for the duplicated limits.

### T5. The Authorized token is documented as the only way to reach an entity, but most handlers discard it or act on the bare handle

Reviewer: design-change, medium. Verifier: **confirmed**, design-change, medium.

**Evidence.** The claim: src/session.rs:5-7, "A handler cannot forget the check because it cannot get the entity without it". docs/design/vtpm.md: "Authorization is a token, not a check".
In the code:
- NV read, write and extend drop the result of `authorize_nv` and `authorize_hierarchy` (src/tpm.rs:1169-1181). They then call `nv.read/write/extend(by, index, ..)` with a plain NvRef and an NvAuth that was built from the raw handle before any check (src/tpm.rs:1146-1151).
- NvDefineSpace, NvUndefineSpace, DictionaryAttackLockReset and DictionaryAttackParameters also discard it (src/tpm.rs:1119, 1137, 1249, 1262).
- `self.object(l)` hands out the whole Object, sensitive area included, for a plain `Loaded` that exists before authorization (src/tpm.rs:1423 and 1772).
- `sign` and `rsa_decrypt` take a plain `Loaded` (src/tpm.rs:2237-2240 and 2297-2300).
- Only create, load, create_primary, pcr_extend and hierarchy_change_auth take the token.
What does catch an omitted check is `assert_eq!(self.checked, self.auth_handles)` in `finish` (src/session.rs:874). That is a runtime panic a guest would trigger.
Related: the design says HMAC, policy and trial sessions are distinct types. Trial is a bool in PolicySession (src/session.rs:123), and policy commands carry a raw u32 to `policy_mut`, which ends in unreachable! (src/tpm.rs:2192-2197).

**Scenario.** Someone adds NV_WriteLock or NV_Increment by copying the NV arm and authorizes handle 1 against the wrong index, or passes `NvAuth::Index` where another index authorized. It compiles, `checked` equals `auth_handles`, and the command acts without the right authorization. `NvAuth::Index => true` in `writable` and `read` (src/nv.rs:286 and 352) relies entirely on the caller getting this right.

**Recommendation.** Owner's decision. Either make the token load-bearing or correct the documents. To make it load-bearing: let the NV authorization return one `Authorized<NvAccess>` holding who and which index, and have the NvStore methods take it. Have `sign`, `rsa_decrypt`, unseal and the lockout setters take `Authorized<_>`. Keep the private area behind an accessor that needs one. Give trial sessions their own Session variant, so the authorization match has no arm for them. This also removes the untested trial check as a separate guard. Do it before the next NV or policy commands are added.

**Verifier.** The token is discarded at src/tpm.rs:1119, 1137, 1171, 1179, 1249 and 1262. The NvStore methods take a plain `NvRef` and an `NvAuth` classified from raw handles at 1146-1151, before any check. `sign` and `rsa_decrypt` take a plain `Loaded` (2237, 2297), and `self.object(l)` returns the sensitive area for any `Loaded`. This contradicts src/session.rs:5-7 and vtpm.md ('it cannot obtain the object otherwise'). `trial` is a bool (src/session.rs:123), while vtpm.md says trial sessions are a distinct type that cannot authorize. Two mitigations: Unseal, Sign and RSA_Decrypt do rebind their handle from the token's `entity()` (1426, 1499), and evict_control uses the provision token's entity (1111). A wholly omitted check trips the assertion at src/session.rs:874 on the first use of that command, so any test of it would show it. Authorizing the wrong entity is what neither the types nor the assertion catch. No handler was found that is wrong today; NvAuth::Index is only built when the two handles are equal.

### T6. Deliberate differences admitted in code comments are missing from the exceptions list

Reviewer: mismatch, low. Verifier: **confirmed**, mismatch, low.

**Evidence.** REVIEW.md says "A difference from the reference that is not listed below is a mismatch" and lists three. The code and design state more:
- src/tpm.rs:1627-1631: a hash sequence where a key belongs answers TPM_RC_SEQUENCE for every command, before authorization. The reference answers per command, after it.
- src/selftest.rs:151-154: two departures in failure mode's GetCapability.
- src/object.rs:492-495: the public/private binding is checked under every parent, not only a parent without fixedTPM.
- src/session.rs:635-638: audit sessions are refused with ATTRIBUTES.
- src/tpm.rs:1783-1784: binding a session to an NV index answers HANDLE.
- src/session.rs:433-437: the lockout follows a build without USE_DA_USED.
- docs/design/vtpm.md, Decisions: the unpatched RSA timing advisory RUSTSEC-2023-0071 is accepted, and it is to be re-checked before each release.
`grep 'RUSTSEC|Marvin|SEQUENCE|audit'` over REVIEW.md, README.md and CLAUDE.md finds nothing. README's Known gaps mentions none of these either.

**Scenario.** The next reviewer, or someone comparing janus with the reference, finds TPM_RC_SEQUENCE before authorization and "fixes" it, or reports it again as a defect. Where no test names the choice, a change to it also goes unnoticed. The RSA advisory's re-check before a release is written only in another repository.

**Recommendation.** Add these to REVIEW.md's list, one line each with the reason and the test that pins it. Write the missing tests, at least for the sequence handle, the audit attribute and the NV bind. Put the capability gaps a client can meet (audit sessions, NV-bound sessions) in README's Known gaps as well.

**Verifier.** REVIEW.md lists three exceptions and says anything unlisted is a mismatch. The code comments do state the others: src/tpm.rs:1627-1631 (SEQUENCE before authorization), src/selftest.rs (two departures in failure mode), src/object.rs:492-495 (binding checked under every parent), src/session.rs:635 (audit sessions refused), src/tpm.rs:1783 (no NV bind). RUSTSEC-2023-0071 appears only in limina's vtpm.md. On tests: tests/sessions.rs:1130-1132 pins TPM_RC_SEQUENCE only for ReadPublic, where the comment says the reference gives the same code, so the actual difference is unpinned. No test covers the audit attribute or an NV bind. The failure-mode departures already have a test (tests/commands.rs:941 on), and a sabotage entry covers the zero-count one. The lockout item is weaker: the TCG build sets USE_DA_USED to YES, but src/session.rs:433-437 follows libtpms, which is also a named oracle, so it is a choice between oracles.

**Verifier's recommendation.** As proposed, but cite the existing failure-mode test for those two departures instead of writing a new one. Word the lockout entry as 'follows libtpms, where the TCG build sets USE_DA_USED'. Pin the sequence case with a command where the answer really differs, such as Sign or Unseal on a sequence handle.

### T7. The public Platform trait carries a self-test override that production never varies

Reviewer: design-change, low. Verifier: **confirmed**, design-change, low.

**Evidence.** - src/lib.rs:77-103: `Platform::self_tests` returns the public enum `SelfTests { Run, Skip, Fail }`. Its own text says "A real platform leaves this as it is", and that Skip is "For tests and fuzzers" and Fail is "for testing it".
- It is consulted on every family test (src/selftest.rs:77-81).
- The only production platform does not override it (libkrun src/devices/src/tpm/janus_backend.rs:28-38). `grep 'fn self_tests'` over libkrun src and limina crates finds nothing. Control: the same name is found in janus's tests/commands.rs:871, tests/every_sequence.rs:23 and fuzz/src/lib.rs.
- Smaller leftovers of the same kind: `cfg(fuzzing)` exposes `read_prefix` and `round_trips` (src/marshal.rs:406 and 415), and Cargo.toml says it "exposes the internal types to the fuzz targets". The modules are private and no fuzz target uses either function.
- src/marshal.rs:12 cites a `marshal` fuzz target that does not exist. fuzz_targets holds execute, prepared, sequence, snapshot and state.

**Scenario.** A second consumer, or a refactor of the device, overrides `self_tests` with Skip to save start-up time. The TPM then reports success from TPM2_SelfTest and GetTestResult without having run any known answer. The shipped library offers this as ordinary API.

**Recommendation.** Move the override out of the production surface. A non-default cargo feature (for example `test-hooks`), enabled by the integration tests and the fuzz crate, could gate the method and the enum. Remove the unused `cfg(fuzzing)` gates and the comment naming the `marshal` target, or write that target: docs/design/vtpm.md asks for a marshal round trip per type.

**Verifier.** `Platform::self_tests` and the public `SelfTests` enum are in src/lib.rs:73-92 and are consulted at src/selftest.rs:77-81. The only production Platform, libkrun's `Host` in janus_backend.rs, does not override the method. A search for `fn self_tests` over libkrun src and limina crates finds nothing, while the same search finds tests/commands.rs:871, tests/every_sequence.rs:23 and 262, and fuzz/src/lib.rs. This is the testing-only public knob the review looks for. The `cfg(fuzzing)` gates occur only at src/marshal.rs:406 and 415; `marshal` is a private module and no fuzz target uses them. src/marshal.rs:12 names a `marshal` fuzz target, but the targets are execute, prepared, sequence, snapshot and state. The knob models the reference's own platform hooks and is documented as test-only, so the risk is only that a future consumer misuses it.

**Verifier's recommendation.** If a cargo feature is used, make sure plain `cargo test` still enables it, for example through a dev-dependency of janus on itself with the feature. With `required-features` alone, commands.rs and every_sequence.rs would be silently skipped, which docs/disciplines.md warns about. Dropping the unused `cfg(fuzzing)` gates and the stale comments in marshal.rs and Cargo.toml is a cleanup that needs no decision.

### T8. Documents and comments describe earlier states of the engine

Reviewer: cleanup, low. Verifier: **confirmed**, cleanup, low.

**Evidence.** In janus:
- README.md, Known gaps: "No endorsement-key certificate". src/ek.rs and `provision_ek_certificate` (src/tpm.rs:593-617) hold one, and the device provisions it.
- src/context.rs:51: sequences, "None can be saved yet". `context_save` saves them (src/tpm.rs:2469-2486).
- src/tpm.rs:1613-1615: a persistent handle, "none can exist yet". EvictControl makes them.
- src/object.rs:132: "(and later `TPM2_Create`)".
- src/capability.rs:73-74: values "for things the engine does not have yet (contexts, NV)".
- Doc comments attached to the wrong item: src/tpm.rs:178-179 (the text for `tick` sits on `time`), src/tpm.rs:839-840 (the text for `handle_name` sits on `provision_handle`), src/crypto.rs:458-462 (the text for `ecc_parameters` sits on a KDF constant).
- src/tpm.rs:2449-2504: `clear_orderly` is true in both arms, so its condition is dead.
In limina's docs/design/vtpm.md:
- Status says "P0 done, P1 next", although the engine, device and snapshot exist and the document describes them as decided.
- The Architecture section says libkrun's aarch64 "builds no ACPI tables" and that the device is found through the device tree. libkrun src/devices/src/acpi.rs:397 builds a TPM2 table, and docs/hardening-backlog.md:1695-1697 says ACPI is the default machine.

**Scenario.** A maintainer planning CRB support or a second EK profile reads vtpm.md and the README, concludes that no ACPI TPM2 table and no EK certificate exist, and designs around gaps that are already closed. A reader of context.rs assumes the Sequence arm is dead code.

**Recommendation.** Correct each line to state what is true now. Rewrite vtpm.md's status, device bullet and phase list as the present design, leaving the phase history to the commits. Move the misplaced doc comments to their items. Drop the `clear_orderly` flag, and update its sabotage entry (sweep.py:170-176), which targets that line.

**Verifier.** Each item was checked. README's Known gaps says there is no EK certificate, but `provision_ek_certificate` exists (src/tpm.rs:593) and libkrun's `certify` calls it. src/context.rs:51 says no sequence can be saved, but `context_save` seals them (src/tpm.rs:2469-2486). The comment 'none can exist yet' at src/tpm.rs:1613-1615 sits above code that resolves persistent handles. src/object.rs:132 says 'and later TPM2_Create', and src/capability.rs:73-74 speaks of contexts and NV as not existing. The doc comments are misplaced at src/tpm.rs:178-179 and 838-840 and src/crypto.rs:458-462. `clear_orderly` is true in both arms (src/tpm.rs:2449-2504). In vtpm.md the status says 'P0 done, P1 next', and the device section says libkrun's aarch64 builds no ACPI tables. libkrun src/devices/src/acpi.rs:397 builds a TPM2 table, and docs/hardening-backlog.md's TPM section calls the ACPI machine the default.

**Verifier's recommendation.** As proposed. The capability.rs:73-74 comment is also attached to the wrong item: it describes the `FIXED` table but sits on `fn fixed`. In vtpm.md, keep the reason CRB is not used, but restate it, since the ACPI TPM2 table now exists and names the TIS start method.
