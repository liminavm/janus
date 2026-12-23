# janus

A TPM 2.0 engine for virtual machines, in safe Rust. It takes command bytes and returns response
bytes; the device that owns it supplies the locality, platform resets and randomness. Written for
limina's virtual TPM.

## Status

The 42 commands its consumers use: lifecycle (`Startup`, `Shutdown`, `SelfTest`,
`GetTestResult`), capabilities, randomness and the clock; PCRs (`PCR_Read`, `PCR_Extend`);
primary, ordinary and sealed objects (`CreatePrimary`, `Create`, `Load`, `ReadPublic`, `Unseal`,
`EvictControl`); signing and decryption (`Sign`, `RSA_Decrypt`, `ECC_Parameters`, `TestParms`);
hashing and hash sequences; HMAC and policy sessions (`StartAuthSession` with salting, binding and
AES-128-CFB parameter encryption; `PolicyPCR`, `PolicyAuthValue`, `PolicyPassword`,
`PolicyCommandCode`, `PolicyGetDigest`, `PolicyRestart`); context save, load and flush; NV indexes
(define, undefine, read, write, extend, read public); dictionary-attack protection. That is every
command a stock Fedora guest's systemd (credentials, cryptenroll, PCR policies), clevis,
ssh-tpm-agent, tpm2-pkcs11, the tpm2 OpenSSL provider, the kernel and edk2's measured boot send.

The device that owns a TPM keeps it with [`Janus::state`] (what NV holds, for a file across power
cycles) or [`Janus::snapshot`] (everything, volatile state included, for a suspended machine).

## Known gaps

- **Algorithms.** SHA-256, HMAC, AES-128-CFB, RSA-2048 and ECC P-256, one SHA-256 PCR bank.
  `TestParms` refuses the rest, so a client asking explicitly for a larger key fails.
- **Commands.** No `Import`, `PolicyAuthorize`, `PolicyAuthorizeNV`, `PolicyOR`, `PolicySigned`,
  `PolicySecret` or `EventSequenceComplete`, among others; an unimplemented command answers
  `TPM_RC_COMMAND_CODE`.
- **Sessions.** No audit sessions, and none bound to an NV index.
- **Identity.** janus holds and serves an endorsement-key certificate but issues none: the program
  that owns the TPM signs one for [`Janus::endorsement_key`] and stores it with
  [`Janus::provision_ek_certificate`]. Until then nothing vouches that this TPM is a TPM.
- **Capacity.** Three loaded objects, three loaded sessions, seven persistent objects.

## Licence

MIT OR Apache-2.0, at your option (`LICENSES/`).
