# Application Context (`v1`)

## Purpose
Defines how Area B requests and receives actual application and working-context information from Area C.

## Responsibilities
Area C reports observed application/document state. Area B associates operations with the correct context and rechecks freshness when needed.

## Rules
- Use the shared identifiers, metadata, and error definitions in `common/`.
- Do not infer capabilities, permissions, execution success, or verification results.
- Preserve request/operation correlation identifiers.
- Report unsupported behavior explicitly.
- Changes to required behavior require controlled contract versioning.

## Schemas
- `context-request.schema.json`
- `context-response.schema.json`
