# Linux Engine installation authority

The operator or official bootstrap first authenticates the public verification key through independent delivery. This is the trust decision. Each installation has its own component store, private state, configuration and IPC directory. Roots and status updates work offline. Standalone operation requires the Engine, its shared dependencies, an assessed Node and its own authority. The operator supplies an independent presenter key for governed execution.

## Establishing fresh trust

Write `installation-authority.json` as a private regular file in the private component store. Its exact fields are `format` (1), `mode`, `issuer`, `scope`, `spki` (canonical DER Ed25519 public key encoded in base64) and `root_sha256` (lowercase hex SHA-256 over DER). On a fresh, empty instance, run `node tools/engine/component-admin.js gate enroll -` from verified media. The existing coordinator protocol requires the caller to complete publication and send `done`. The durable format-2 owner anchor binds the exact descriptor digest, installation UUID and canonical store and state paths. Existing installations with another anchor or existing evidence require separate recovery or migration planning. Keep their evidence in place.

| Installation mode | Signed status purpose | Subject requirement |
|---|---|---|
| official-pnap | production | Independent PNAP root, issuer and scope; exact assessment and native boundary digests; distinct producer and reviewer; owner disposition digest |
| standalone-operator | operator | Independent operator root, issuer and scope; exact assessment and native boundary digests; signed readiness member and caller binding for execution connections |

For either domain, the detached signature is 64 raw Ed25519 bytes over the concatenation of UTF-8 `parametric-admission/v1` for format 1 or `parametric-admission/v2` for format 2, a NUL byte, the exact mode in UTF-8, a NUL byte and the unmodified status bytes. The independently authenticated root remains fixed. An in-band public key, a qualification record or an edit to the status selector cannot switch the authority.

## Offline packet promotion

The manager stages the independently reviewed status bytes at `STORE/status-pending/STATUS_SHA` and the 64 raw signature bytes at `STORE/status-pending/SIGNATURE_SHA.sig`. Both names are lowercase hexadecimal SHA-256 digests of the respective exact bytes. Staging is immutable and separate from the last authenticated packet. The manager runs the selected verified Engine helper without a shell.

```text
node tools/engine/component-admin.js promote-pending GEN BASE_REV BASE_SHA STATUS_SHA SIGNATURE_SHA
```

`GEN` and the base head come from the reviewed installation selection. Use `0 -` for a first head. The helper takes the exclusive stopped installation owner, authenticates the packet under the enrolled domain, checks issuer, scope, reader, validity, revision and withdrawals, and compares the base before publication. It flushes the retained packet, floor and selection and rereads their agreement before acknowledging. An acknowledged head has the exact shape `{revision,sha256}`. The manager rechecks its generation and selection before reporting success.

| Engine reply | Meaning under the held owner |
|---|---|
| `{state:"acknowledged",head}` | The requested packet was authenticated and its head durably confirmed. |
| `{state:"refused",code,effect:"unchanged",head}` | The helper verified the reviewed base, including a null initial head. |
| `{state:"refused",code,effect:"changed",head}` | The verified head differs from the reviewed base. This observation leaves causation open. |
| `{state:"refused",code,effect:"indeterminate",head:null}` | The helper could not verify the durable pair under ownership. Examples include a busy installation, a split floor and an unresolved owner. |

The helper emits one bounded JSON reply on normal completion. `ADMISSION_SIGNATURE` means verification failed under the installed public key. `ADMISSION_AUTHORITY` covers an incompatible identity, purpose or trust binding. A stale revision or reviewed base produces `ADMISSION_STALE`. Ownership contention and abandoned ownership have distinct `ADMISSION_BUSY` and `ADMISSION_RECOVERY` codes. `ADMISSION_EXPIRED`, `ADMISSION_TIME`, `ADMISSION_REQUIREMENT`, `ADMISSION_WITHDRAWN`, `ADMISSION_PIN`, `ADMISSION_INVALID`, `ADMISSION_FLOOR` and `ADMISSION_UNAVAILABLE` cover the other verified refusal classes. A timeout, signal, malformed reply or unsupported helper leaves the outcome indeterminate. Manager and UI diagnostics must suppress arbitrary child output.

After an interrupted invocation, inspect the installation and follow its existing quiescence and owner recovery procedure. Explicitly retry the identical generation, base head and packet digests. Each attempt verifies the submitted signature, even for the current digest. If the original head is still active, publication may proceed. If the durable floor advanced first, only its exact packet may finish the split. If the desired head is already settled, its recorded predecessor or the current head is an acceptable base. Duplicate acknowledgement leaves the accepted packet and floor bytes intact. An unrelated intervening head requires fresh review. If the exact accepted packet expires during an interrupted publication, the helper can finish its recorded transition and returns an expiry refusal. The observation time remains durable and a fresh signed successor can advance from that head.

Format 2 uses the same offline command with a versioned signature domain, per-edition terms and a separate admission-reader floor. [Format and migration](PERSISTENT_ADMISSION.md).

The earlier selector-based `refresh-policy CURRENT_GENERATION` and live Engine SIGHUP still authenticate their own reviewed input at `STORE/status-inputs/SHA`, its detached `.sig`, and `CONFIG/parametric-platform/security-trust.json`. Offline pending promotion leaves these files intact. Format 1 status lifetime is at most 30 days, with the seven-day warning. A receipt withdrawal persists across later omissions. Reinstatement needs an authenticated disposition naming the withdrawn receipt and revision.

## Entry points and boundaries

Selected package discovery, in-process composition, direct Engine startup, governed worker callbacks, connection, request review and transport release require the selected installation and current signed head. The sole Primary and executable descriptor must match the signed Node binding. The loader checks the exact entry immediately before import. Runtime exports must match the pinned capability schemas, effects and declarations. A managed owner records the selected live socket path and inode against its nonce. Copied clients check that binding before sending the local invocation credential. Capture the effective installation directories with `engineConnectorEnvironment(ipc)` before launching an isolated client. Empty in-process inspection can initialize without a Node.

`openAdmission({requiredDomain:'official-pnap'})` and `withAdmission(request,run,{requiredDomain:'official-pnap'})` let official callers require the installed domain. Use the owner-bound callback's recheck immediately before each effect after asynchronous work. Inert `inspectPolicy()` and `inspect(edition)` report the authenticated `authority:{mode,root_sha256}` on success. Only the applicable head and exact receipt can support a fresh operational check.

The inert official query `node tools/engine/component-admin.js offers INDEX` returns `{admission:{mode,index_sha256,revision,sha256},nodeOffers:{edition:receipt}}` or a bounded `{error}`. The manager intersects the authenticated pairs with the exact index and freezes head, generation, edition and receipt for review. A target must prove its bound authority protocol and compatible history reader before Node import. Protected repair restores exact inert bytes under the existing floor, including after expiry or withdrawal.

Admission establishes eligibility. The independent signed request decision, session Ask/Block, one-call budget, durable commitment, native verification and recovery process continue to govern each invocation. An unresolved outcome continues to hold execution. A complete same-host rollback of all trust and monotonic state needs an independent freshness anchor to detect. A backup alone cannot authorize resumption.

## Distribution and qualification

The shared verifier and standalone Engine use local Ed25519 and filesystem primitives. The official distribution supplies the PNAP key through its authenticated bootstrap. The standalone distribution uses an independently established operator key. Signing and root rotation governance belong to the respective authority. The first-party source follows the accepted Apache-2.0 distribution direction; packaging owners reconcile notices and third-party licenses. The signed integration fixtures create disposable keys and synthetic assessments. They demonstrate mechanics only. Production use requires the actual PNAP review, acceptance, independently delivered public root and installed integration qualification.
