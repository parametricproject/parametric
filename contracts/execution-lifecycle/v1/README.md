# Execution Lifecycle (`v1`)

## Purpose
Defines acceptance, execution state, cancellation, timeout, and reconciliation.

## Responsibilities
Area B coordinates and tracks lifecycle. Area C executes and reports actual state. Cancellation requested is not cancellation completed. Communication loss does not prove failure; unknown state must be reconciled.

## Rules
- Use the shared identifiers, metadata, and error definitions in `common/`.
- Do not infer capabilities, permissions, execution success, or verification results.
- Preserve request/operation correlation identifiers.
- Report unsupported behavior explicitly.
- Changes to required behavior require controlled contract versioning.

## Schemas
- `execution-request.schema.json`
- `execution-status.schema.json`
- `cancellation-request.schema.json`
- `cancellation-response.schema.json`
