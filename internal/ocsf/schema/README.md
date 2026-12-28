# Pinned OCSF Schema

`ocsf-schema.json` is the lean compiled OCSF schema (compiler format `compile_version: 1`) consumed by
`github.com/ocsf/ocsf-toolkit`.

- **OCSF schema version:** `1.9.0`
- **Compiler format:** `compile_version: 1` (lean compiled output, not browser-mode)
- **Source:** `github.com/ocsf/ocsf-schema` v1.9.0, compiled by the OCSF Schema Compiler and pinned from
  `github.com/ocsf/ocsf-toolkit@v0.9.0/test/ocsf-schema-v1.9.0.json`
- **SHA-256:** `1ac8e0b399bd039fea8eee9eb5867abafa6b878a346a10a9d5e549abe222c894`

The file is embedded at build time with `//go:embed`; runtime and tests never fetch schema files over the
network.
