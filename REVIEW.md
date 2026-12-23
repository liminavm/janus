# Reviewing janus

janus follows limina's [design review](https://github.com/liminavm/limina/blob/main/docs/reviews/README.md): three read-only reviewers with one focus each
(overall, ahead, tenets), then an agent for each that tries to refute the findings. Bugs, mismatches
and cleanups are fixed; design changes go to the owner. It also follows limina's
[disciplines](https://github.com/liminavm/limina/blob/main/docs/disciplines.md). This file holds what is janus's own.

**Held against:** `CLAUDE.md`, this file, limina's `docs/design/vtpm.md`, and the oracles: the TPM
2.0 Library specification, the TCG reference implementation, and swtpm's answers in `tests/corpus/`.
A difference from the reference that is not listed below is a mismatch.

**Where to look**

- Overall: what each fuzz target and corpus replay found, and whether the type behind it now rules
  out the rest of its class.
- Ahead: the commands consumers send that janus does not serve yet, and the state and snapshot
  formats, which every new kind of state has to join.
- Tenets: every path from the command buffer to a panic; secrets that are copied or compared outside
  their types; guards without a sabotage entry.

## Risky patterns

The list is short because the project is young. Add to it from defects janus has really had.

- **Arithmetic sized for the first caller.** `rem_small` was written for small trial primes and then
  used with the key's exponent, where a `u32` overflowed: a template from the guest could panic the
  engine (43772cf). *Closes it:* the function's type states the range it takes, and a proof covers
  all of it.
- **A loop that ends only if the platform behaves.** RSA blinding draws until a value fits. A
  platform whose randomness repeated never gave one, and the command never returned (0ecdbfd).
  *Closes it:* a generator of our own, seeded once for each operation. Every other wait on the
  platform or the guest has a bound.
- **A fresh state that no real TPM is in.** A newly made TPM reported that its last shutdown had been
  lost (03ab45a). *Closes it:* the first state is the one the reference's manufacture step leaves,
  field by field.
- **A checker that did not run.** The sweep's Kani witnesses exited without matching a proof and
  counted as caught (d155719), and an aborted test counted as no witness at all (b4fc67d).
  *Closes it:* a witness counts only if it is seen to have run.

- **A decoder that checks less than later code relies on.** A state file or snapshot with an RSA
  prime that does not divide its modulus, an extend index of the wrong size, or a saved session
  newer than any save loaded, and a later command panicked (5c2504e, 61e0fa9, a3c215e). *Closes it:*
  the decoder and the command that makes the value share one function, and the `state` and
  `snapshot` fuzz targets send commands to what they restored.
- **A name given by hand beside a table that knows it.** `NV_ReadPublic` left its index out of the
  cpHash, so every session on it failed (c63012a). *Closes it:* `read_auth` checks in every
  test that a command gives as many names as the command table gives it handles.
- **A secret wiped in its type and copied on the way there.** Buffers that grew, decrypted
  parameters and a change of the TPM's stage left secrets in freed memory (83dcd30, e380955).
  *Closes it:* `harness/wipe` looks for them in every block as it is freed.

## Deliberate exceptions

- **Fewer key sizes and curves than swtpm.** janus refuses RSA-1024, RSA-3072 and every curve but
  P-256, with the codes the reference gives for a size or curve it was built without. *Pinned by*
  `test_parms_accepts_what_janus_implements`.
- **The clock is saved every 2^22 ms, about 70 minutes, and TPM_PT_CLOCK_UPDATE says so.** That is
  the reference's `NV_CLOCK_UPDATE_INTERVAL`; swtpm's build uses 2^12. Every save makes the device
  write the state file while a command waits. *Pinned by*
  `the_clock_is_saved_at_the_interval_the_tpm_reports`.
- **A running hash sequence where a key belongs is TPM_RC_SEQUENCE, before authorization.** The
  reference lets each command find out after it, with a code of its own. One check where the handle
  is resolved serves every command, and a client sends no such command on purpose. *Pinned by*
  `a_running_sequence_is_no_key_whatever_its_authorization`.
- **No audit sessions:** the audit attribute is TPM_RC_ATTRIBUTES on the session. No consumer
  measured sets it. *Pinned by* `a_session_that_asks_to_audit_is_refused`.
- **No session bound to an NV index:** one that is defined is TPM_RC_HANDLE, as one that is not.
  No consumer measured binds to one. *Pinned by* `a_session_does_not_bind_to_an_nv_index`.
- **GetCapability in failure mode gives an empty list** for a count of zero and for a property past
  FIRMWARE_VERSION_2. The reference writes a property its list does not declare for the first, and
  FIRMWARE_VERSION_2's value under the other tag for the second. *Pinned by*
  `a_failed_self_test_answers_only_get_test_result_and_properties_until_init`.
- **Dictionary-attack lockout follows libtpms**, the TPM swtpm runs, where the TCG build sets
  `USE_DA_USED` and `ACCUMULATE_SELF_HEAL_TIMER`: every Startup after no orderly shutdown counts a
  failure, whether or not a protected entity was used, the first use of one is never answered with
  TPM_RC_RETRY, and the healing timers start again at every Startup. *Pinned by*
  `a_startup_after_no_orderly_shutdown_counts_a_failure`.
- **RSA private operations carry RUSTSEC-2023-0071** ("Marvin"), a timing advisory on the `rsa` crate
  with no fixed release. janus blinds every private operation, which narrows the leak and does not
  close it. Nothing pins this: check the advisory again before each release, and take a fixed
  version when there is one.
- **The corpus replay stops at a session salted to swtpm's key**, whose private half only swtpm has.
  `tests/sessions.rs` takes over from there, with a client written from the specification.
- **`zeroize` is held at 1.9.1**, since Kani cannot model the barrier in 1.9.2 (`CLAUDE.md`,
  *Checkers*). *Pinned by* the lock file.
