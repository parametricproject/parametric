# Persistent admission — private Engine interface

## Status and signing

Use one snapshot per enrolled authority, issuer and scope. The installed trust descriptor fixes the public root and mode. Both production and independently administered standalone installations can use the dual reader. The format 1 signature, positive validity interval of at most 30 days, packet-wide exclusive expiry and seven-day warning retain their original semantics.

Format 2 requires UTF-8 JSON up to 8 MiB with distinct member names. Its top-level fields are `format:2`, `reader:2`, `issuer`, `scope`, `purpose`, `issued_at`, `revision`, `index_sha256`, `verifier_sha256`, `common_files`, `subjects` and `history`. Keep the existing generation, verifier, common bytes, subject byte pins, catalog, native assessment and caller semantics. Revisions are positive safe integers. All time fields use canonical UTC with milliseconds as produced by JavaScript Date.toISOString(). The snapshot becomes applicable from issue time, subject to the durable clock floor. Format 2 omits the format 1 packet deadline and reinstatements list.

The detached Ed25519 signature is 64 raw bytes over UTF-8 `parametric-admission/v2`, NUL, the exact mode (`official-pnap` or `standalone-operator`), NUL, and the original unmodified status bytes. Packet and signature have separate SHA-256 pins. Staging, owner acquisition, exact retry, bounded replies and durable acknowledgement follow the existing pending-packet protocol. Live owner refresh can also authenticate the exact selected packet. Official purpose is `production`; standalone purpose is `operator`.

Each admitted subject must supply its exact `product_receipt_sha256`, `owner_disposition_sha256`, and exactly one validity object. The two forms are:

```text
{"kind":"persistent"}
{"kind":"finite","expires_at":"<canonical UTC>","disposition_sha256":"<exact owner disposition SHA-256>"}
```

The finite deadline belongs to the reviewed disposition. At equality with the deadline that receipt is ineligible. An already-expired finite subject can be represented in a valid snapshot containing other eligible subjects. A withdrawn row carries the withdrawal disposition digest and has no validity. An omitted receipt is unavailable even when its last disposition was admission. Inspection reports the last authenticated evidence. A disconnected installation cannot learn an undelivered withdrawal; persistent admission removes the automatic expiration bound on that exposure. Admission conveys eligibility only. Request decisions, Ask/Block, single-call accounting, verification and recovery remain independent.

## Cumulative history

`history` maps each exact lowercase 64-hex receipt to `{edition,events}`. Each edition identifies a single immutable receipt in the cumulative history. Each record has at least one event. Event revisions strictly increase within the receipt and cannot exceed the snapshot revision. Every event names a new, distinct reviewed disposition digest for that receipt. The last event must agree with any subject row, including the exact validity object for an admitted row.

| Event | Exact event fields and meaning |
|---|---|
| Initial admission | `action:"admit", revision, disposition_sha256, validity` |
| Superseding review | `action:"supersede", revision, disposition_sha256, validity` following an admitted disposition |
| Withdrawal | `action:"withdraw", revision, disposition_sha256`. May be the first historical event. |
| Reinstatement | `action:"reinstate", revision, disposition_sha256, withdrawn_revision, validity` following withdrawal. The referenced revision must equal that withdrawal. |

A new snapshot must retain every observed history prefix, including omitted receipts. All appended v2 events must postdate the previously accepted v2 revision. This permits an offline installation to skip releases while checking intervening withdrawals and reinstatements. A stable row and its history may be repeated. Changing its finite deadline or moving to persistent requires a new reviewed event. The bound on packet size still applies; any future history compaction needs a separately authenticated continuity protocol.

## Installed migration and recovery

1. Install the dual reader under the existing trust root. For an established installation, use the normal authenticated, finite v1 bridge status measuring the actual target composition and accepting the source and successor reader digests. Preserve the authenticated revision and execution history through the owner-held switch. A binary update alone changes no admission term.
2. Establish a reviewed v2 snapshot at a higher revision. Import existing v1 withdrawal floors into its signed history, preserving each receipt and withdrawal revision. Any newly effective admission requires a fresh reviewed event after the accepted v1 revision. A v1 expiry cannot disappear merely by reinterpreting old bytes.
3. The owner retains and syncs the packet and signature. When crossing from an established v1 floor it also writes a transition receipt binding the exact old floor bytes, installation, generation, new head and signature digest. Before publishing the first usable v2 floor it atomically selects format 4 with `admission_reader:2`. The separate `minimum_reader:1|2` remains the required execution-history storage reader. Keep both values across supported changes of generation. Fresh enrolled installations can start directly in v2. The later provenance transition changes only the history minimum.
4. A fenced selection with a mismatching floor cannot authorize any subject. After interruption inspect the owner, complete the existing quiescence recovery if required, then retry the same packet and signature. The reader verifies the saved predecessor floor before completing a split crossing. For later v2 revisions the durable floor advances before selection under the existing exact-retry protocol. A v1 packet cannot downgrade an installation already using format 4. A coherent rollback of every state and trust copy remains outside the software freshness guarantee.
5. Target readiness and inert repair verify the measured target's `admission-reader-info` result and, independently, its execution-history/provenance result before any Node import. The private target and repair acknowledgements include `admission_reader:2` for format 4. Preserve the full selection in the final comparison and publish. An expired selected edition can prevent activation of a composition that includes it; its expiry does not disable unrelated eligible editions in the active composition. Recompose explicitly if necessary. Static repair may restore exact bytes while an edition is held or expired.

## Launcher, distribution and Assurance

For v2, `inspectPolicy()` returns `format:2, state:"current", issued_at` and the authenticated authority/issuer/scope/head, without a packet expiry. Display “last authenticated snapshot” and its date. `inspect(edition)` returns the signed admitted term and `validity_state` of `persistent`, `current`, `expiring` or `expired`. Expired rows carry `disposition:"expired",code:"ADMISSION_EXPIRED"`. Keep withdrawal, missing evidence and recovery holds distinct. The offers helper excludes an expired receipt. A read-only query never authorizes an import or native operation.

CD must package the new `tools/engine/admission-snapshot.js` with the changed reader/owner/runtime modules, publish new immutable identities only through the normal approval process, and update bootstrap, manager, Launcher selection parsers and stager to preserve the two reader minima. Keep official-only inputs bound to production purpose and the independently established public root. Compare all history and admission evidence on fresh, update, rollback and repair paths. Node Dev owns FreeCAD dependency remediation. Its existing IA-03 treatment ends no later than 2026-12-29T05:02:16.000Z; an issuer including that edition under this treatment must use a finite term ending by that instant, or withhold the receipt. No source rule names FreeCAD.

Independent Assurance should verify the exact candidate bytes, malformed/ambiguous terms, cross-domain signatures, expired-row isolation, skipped and conflicting revisions, actual old-reader exclusion, clock regressions, refusal at release after durable commitment, and the packaged manager and Launcher paths. Use separate disposable keys and peers. The engineering status fixtures do not confer official admission.
