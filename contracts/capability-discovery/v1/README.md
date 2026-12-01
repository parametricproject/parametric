# Capability Discovery (`v1`)

## Purpose
Defines how Area C advertises operations and how Area B discovers, validates, indexes, and exposes them.

## Responsibilities
Area C publishes truthful capability definitions. Area B validates and registers them. Capability availability does not imply authorization.

## Rules
- Use the shared identifiers, metadata, and error definitions in `common/`.
- Do not infer capabilities, permissions, execution success, or verification results.
- Preserve request/operation correlation identifiers.
- Report unsupported behavior explicitly.
- Changes to required behavior require controlled contract versioning.

## Schemas
- `capability.schema.json`
- `capability-list.schema.json`
