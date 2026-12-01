# Authorization and Approval (`v1`)

## Purpose
Defines how platform permissions and human approval requirements are communicated and enforced before execution.

## Responsibilities
Area B owns platform authorization and approval coordination. Area C declares operation requirements and enforces native restrictions. Approval is bound to the exact operation; changed parameters require reauthorization.

## Rules
- Use the shared identifiers, metadata, and error definitions in `common/`.
- Do not infer capabilities, permissions, execution success, or verification results.
- Preserve request/operation correlation identifiers.
- Report unsupported behavior explicitly.
- Changes to required behavior require controlled contract versioning.

## Schemas
- `authorization-request.schema.json`
- `authorization-response.schema.json`
