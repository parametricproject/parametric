# Execution Result and Error (`v1`)

## Purpose
Defines how Area C reports operation outcomes and how Area B processes them.

## Responsibilities
Area C returns actual outcomes, results, warnings and errors. Area B correlates and processes them. Execution success is distinct from verification success.

## Rules
- Use the shared identifiers, metadata, and error definitions in `common/`.
- Do not infer capabilities, permissions, execution success, or verification results.
- Preserve request/operation correlation identifiers.
- Report unsupported behavior explicitly.
- Changes to required behavior require controlled contract versioning.

## Schemas
- `execution-result.schema.json`
- `execution-error.schema.json`
