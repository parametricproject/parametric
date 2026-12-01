# Module Registration (`v1`)

## Purpose
Defines how Area C publishes an execution module and how Area B validates, registers, monitors, disables, and removes it.

## Responsibilities
Area C publishes a manifest and health state. Area B validates identity, application, contract support and entrypoint metadata. Registration does not authorize execution.

## Rules
- Use the shared identifiers, metadata, and error definitions in `common/`.
- Do not infer capabilities, permissions, execution success, or verification results.
- Preserve request/operation correlation identifiers.
- Report unsupported behavior explicitly.
- Changes to required behavior require controlled contract versioning.

## Schemas
- `manifest.schema.json`
