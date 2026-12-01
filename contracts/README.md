# Parametric Platform — B–C Contracts

**Specification:** PP-CONTRACT-BC  
**Version:** 1.0.0  
**Status:** Approved logical architecture; initial schema baseline  
**Schema dialect:** JSON Schema Draft 2020-12

This directory contains the authoritative language-neutral logical contracts shared by Area B (Parametric Integration Core) and Area C (Application Execution Modules).

## Contract groups

1. `module-registration/`
2. `capability-discovery/`
3. `application-context/`
4. `operation-request/`
5. `validation/`
6. `authorization/`
7. `execution-lifecycle/`
8. `execution-result/`
9. `verification/`

Shared definitions are in `common/`.

## Governing rules

- Area B remains application-independent.
- Area C owns application-specific execution and native API translation.
- Registration does not authorize execution.
- Capability availability does not imply authorization.
- Validation does not imply authorization or execution.
- Execution completion does not imply verification success.
- Cancellation requested does not mean cancellation completed.
- Unknown execution state must not be reported as failure without evidence.
- Compatibility must be demonstrated through conformance tests.
- Breaking changes require a new major contract version and migration policy.
- Transport and programming language are not prescribed.

## Schema note

The `.schema.json` files are initial Draft 2020-12 examples. The logical contract architecture is approved; transport bindings, authentication, detailed retry semantics, and other listed open decisions remain separate technical decisions. Schema files define message shape; the individual `v1/README.md` files define behavior and responsibilities.

See `SPECIFICATION.md` for the complete B–C specification.
