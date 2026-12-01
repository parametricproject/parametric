# Area B–C Interface Contract Specification

**Document ID:** PP-CONTRACT-BC  
**Version:** 1.0.0  
**Status:** Approved logical architecture; initial machine-readable schema baseline  
**Schema dialect:** JSON Schema Draft 2020-12

## Purpose

Defines the standardized interfaces through which Area B (Parametric Integration Core) communicates with Area C (Application Execution Modules). It enables independently developed modules to work with compatible Integration Cores without application-specific modifications to Area B.

## Nine approved contract groups

1. Module Registration
2. Capability Discovery
3. Application Context
4. Operation Request
5. Validation and Preparation
6. Authorization and Approval
7. Execution Lifecycle
8. Execution Result and Error
9. Verification

## Responsibilities

Area B owns generic discovery, registration, coordination, authorization enforcement, lifecycle management, result processing, and verification evaluation.

Area C owns module and capability publication, application-state reporting, application-specific validation, native API translation, execution, and application-specific verification.

Area B must not contain application-specific execution logic. Area C must not bypass Area B's platform authorization and execution coordination.

## Common rules

- Every externally consumed contract has an explicit version.
- Identifiers are opaque and unique within their scope.
- Shared errors use `common/errors/error.schema.json`.
- Registration does not grant execution permission.
- Capability availability does not imply authorization.
- Validation does not imply authorization or execution.
- Execution completion does not imply verification success.
- Cancellation requested does not mean cancellation completed.
- Communication loss does not automatically prove failure.
- Unknown execution state must be reported as unknown until reconciled.
- Breaking changes require a new major version and migration policy.

## Execution sequence

1. Area C publishes its module manifest.
2. Area B validates and registers the module.
3. Area B discovers capabilities.
4. Area B obtains application context.
5. Area B submits an operation request.
6. Area B validates generic structure.
7. Area C performs application-specific validation and preparation.
8. Area B evaluates authorization requirements.
9. Area B obtains human approval when required.
10. Area B authorizes execution.
11. Area C executes and reports lifecycle state.
12. Area C returns a structured result or error.
13. Area B coordinates verification.
14. Area C inspects actual application state and reports evidence.
15. Area B evaluates evidence and returns the outcome.

Implementations may combine internal steps while preserving contract semantics and authorization boundaries.

## Transport independence

These contracts define logical interfaces and data semantics, not a mandatory transport. JSON Schema, OpenAPI, MCP, AsyncAPI, Unix-domain sockets, HTTP, or other justified mechanisms may be used as bindings. Transport adapters must not change contract meaning.

## Conformance

Area B must demonstrate discovery, manifest/capability validation, authorization enforcement, execution coordination, state management, error handling, result processing, and verification coordination.

Area C must demonstrate manifest/capability publication, valid input handling, application-state inspection, authorized execution, status reporting, structured results, and verification.

Message exchange alone is insufficient; compatibility must be demonstrated through conformance tests.

## Security

Implementations must enforce least privilege, validate inputs, prevent unauthorized execution, preserve approval integrity, protect secrets, and avoid alternate paths that bypass Area B's authorization boundary.

## FreeCAD reference implementation

FreeCAD is the initial reference application. Its module is expected to expose capabilities for Sketcher, PartDesign, Part, and Spreadsheet. Initial sketch workflows should support creation, geometry, constraints, inspection, and degrees-of-freedom verification.

Application-specific capability schemas belong to Area C and are referenced by the generic operation request contract.

## Open technical decisions

- Transport and transport-specific bindings.
- Module authentication and trust establishment.
- Capability namespace governance.
- Discovery mechanism.
- Detailed lifecycle transition and retry semantics.
- Idempotency mechanism and persistence scope.
- Cancellation guarantees.
- Context freshness and expiration.
- Verification evidence provenance.
- Conformance test tooling.

These decisions are not resolved by the example schemas and must be documented separately.
