# Operation Request (`v1`)

## Purpose
Defines the standardized request Area B sends to Area C to invoke an advertised capability.

## Responsibilities
Area B validates generic structure and routes the request. Area C interprets capability-specific parameters and rejects unsupported input. Area B must not contain application-specific parameter semantics.

## Rules
- Use the shared identifiers, metadata, and error definitions in `common/`.
- Do not infer capabilities, permissions, execution success, or verification results.
- Preserve request/operation correlation identifiers.
- Report unsupported behavior explicitly.
- Changes to required behavior require controlled contract versioning.

## Schemas
- `operation-request.schema.json`
