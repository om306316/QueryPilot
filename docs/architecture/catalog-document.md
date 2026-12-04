# Canonical schema documents

`backend/app/connectors/catalog_document.py` validates and encodes the internal
reader's **untrusted** `DiscoveredCatalog` as a bounded format-version-1 JSON
document. This is preparation for immutable control-plane storage, not that
storage implementation or a trusted/authorized SQL catalog.

The codec reuses the discovery inventory ceilings and supported identifier
syntax. It requires unique selected relations/columns, valid primary-key and
foreign-key column membership/order, matching composite arity, unique
source/constraint names, known selected endpoints and exact Boolean flags.
System schemas, unsupported metadata, duplicate key columns and invalid Unicode
surrogates reject. PostgreSQL type display text remains bounded, uninterpreted
metadata, not executable type/operator approval.

Encoding sorts relation and FK inventories deterministically but preserves
physical column order and PK/FK order. Sorted JSON object keys, compact
separators and ASCII escaping produce canonical bytes; money/data rows,
connection settings, samples and comments are not document fields. The byte
ceiling is **1,048,576**, including JSON escaping, not one million Python
characters. A frozen wrapper carries the payload (excluded from its repr) and
lowercase SHA-256 content digest.

Decoding bounds bytes before parsing, checks the digest and strict versioned
JSON types, validates the graph again and requires an exact canonical-byte
round trip. Unknown fields, duplicate JSON keys, alternate formatting/inventory
ordering, unsupported versions, coercible booleans, corruption and malformed
UTF-8/JSON reject with a static error that never echoes the input. No silent
normalization occurs when reading a supposedly canonical persisted document.

The digest is **unkeyed integrity/identity, not a signature**. Someone able to
replace a document and its hash can construct a different valid document.
Neither it nor frozen Python records authenticates a source, proves real schema
facts, verifies row isolation or grants access. The future publication boundary
must bind an authorized producer to the tenant/source/immutable credential and
current revisions, audit an atomic complete-version/head change and prevent
mutation. The separate [internal publication increment](schema-publication.md)
implements storage and atomic revision checks; it does not prove producer/source
truth. Consumers still need live logical object/column grants before building
SQL-admission inputs. No endpoint, worker, unwrap or query path is enabled by
this codec.

Focused cases exercise both directions of invalid graph validation, deterministic
ordering, strict/unknown/corrupt JSON, redacted errors and the exact byte ceiling
versus one byte over using non-ASCII escape expansion. All 31 codec cases pass
locally; full backend/AI regression passes 398 cases with 53 integration skips.
Ruff and mypy (80 files) pass. Actual private Actions
[47426293433](https://github.com/om306316/QueryPilot/actions/runs/47426293433)
passed at `47b94ac40f5a92bac8ff20887b3dabc024262895`: all 451 backend/AI cases,
32 frontend cases, migrations/drift, Redis/worker, actual source TLS, Compose
and Chromium. This verifies the codec and existing gates, not publication or
analytical execution.
