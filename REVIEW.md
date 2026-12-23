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

## Deliberate exceptions

- **Fewer key sizes and curves than swtpm.** janus refuses RSA-1024, RSA-3072 and every curve but
  P-256, with the codes the reference gives for a size or curve it was built without. *Pinned by*
  `test_parms_accepts_what_janus_implements`.
- **The clock is saved every 2^22 ms, about 70 minutes, and TPM_PT_CLOCK_UPDATE says so.** That is
  the reference's `NV_CLOCK_UPDATE_INTERVAL`; swtpm's build uses 2^12. Every save makes the device
  write the state file while a command waits. *Pinned by*
  `the_clock_is_saved_at_the_interval_the_tpm_reports`.
- **The corpus replay stops at a session salted to swtpm's key**, whose private half only swtpm has.
  `tests/sessions.rs` takes over from there, with a client written from the specification.
- **`zeroize` is held at 1.9.1**, since Kani cannot model the barrier in 1.9.2 (`CLAUDE.md`,
  *Checkers*). *Pinned by* the lock file.
