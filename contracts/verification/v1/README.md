# Verification (`v1`)

## Purpose
Defines how Area C inspects actual application state and reports evidence for Area B to evaluate.

## Responsibilities
Area C performs application-specific checks and reports observed values/evidence. Area B evaluates requested acceptance criteria. A successful API call is not verification.

## Rules
- Use the shared identifiers, metadata, and error definitions in `common/`.
- Do not infer capabilities, permissions, execution success, or verification results.
- Preserve request/operation correlation identifiers.
- Report unsupported behavior explicitly.
- Changes to required behavior require controlled contract versioning.

## Schemas
- `verification-request.schema.json`
- `verification-response.schema.json`
