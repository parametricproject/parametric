# Validation and Preparation (`v1`)

## Purpose
Separates request validation and operation preparation from authorization and execution.

## Responsibilities
Area B validates generic structure and policy requirements. Area C validates application-specific parameters and prepares the operation. Valid does not mean ready, authorized, or executed.

## Rules
- Use the shared identifiers, metadata, and error definitions in `common/`.
- Do not infer capabilities, permissions, execution success, or verification results.
- Preserve request/operation correlation identifiers.
- Report unsupported behavior explicitly.
- Changes to required behavior require controlled contract versioning.

## Schemas
- `validation-request.schema.json`
- `validation-response.schema.json`
