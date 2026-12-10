# ADR 0001: Validate the collection registry with JSON Schema and Python

- Status: Accepted
- Date: 2026-11-24
- Last amended: 2026-12-10 for stable-release hardening
- Roadmap: [W1 Archive MVP](../roadmap.md#6-roadmap)

## Context

`collections.yaml` is product data used by acquisition, serving, and later administrative
tools. It needs a strict, documented contract that non-Python tools can consume. Validation
also needs a few semantic checks that JSON Schema cannot express cleanly, such as unique
collection identifiers and safe URL-template placeholders.

## Options considered

1. **Hand-written Python validation only.** Minimal dependencies, but the contract would be
   implicit in code and easy for other implementations or documentation to drift from.
2. **Python model library only.** Good Python ergonomics, but makes Python classes the source
   of truth and adds friction for tools written in other languages.
3. **JSON Schema plus a small Python validator.** JSON Schema owns structure and scalar
   constraints. Python loads YAML safely and checks cross-record and URL-template semantics.

## Decision

Use JSON Schema Draft 2020-12 as the language-neutral registry contract. Use PyYAML with
duplicate-key detection to load YAML and `jsonschema` to apply the schema. Keep semantic
checks small and explicit in the Python validator.

The validator rejects unknown fields so misspellings fail loudly. The initial supported language
is English (`en`) only because English Wikipedia is the sole Wave 1 registry entry. Spanish is
planned, not part of the current registry or schema. Adding Spanish or another language requires a
reviewed registry and schema change with matching tests and public support documentation.

## Consequences

- Other tooling can validate or generate the registry without importing TangleArk's Python
  package.
- Python remains the supported CLI implementation, but not the owner of the data format.
- Schema and semantic checks must ship and be versioned together.
- Adding a language or field is an explicit contract change with tests and changelog entry.
- Public capability claims must derive from the shipped registry and schema, not a planned
  collection list.
