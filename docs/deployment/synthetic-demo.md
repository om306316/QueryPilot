# Reproducible synthetic commerce source

This is an operator-only development/test fixture, not customer onboarding or an
analytical API. It does not connect the application to a database, establish
source/object/column permissions, bypass network admission, or run an LLM.

## Dataset contract

`ai_engine/demo/commerce.py` fixes generator version `commerce-v1`, default seed
`1729`, USD, UTC and reference clock **2026-04-01T00:00:00Z**. It generates 300
customers, 24 products, 1,885 orders, 3,743 historical order items and 2,172 payment
events. Source IDs have no control-plane tenant meaning. Names are explicitly
synthetic and addresses use reserved `example.invalid`.

The five business tables use the approved
[demo schema and definitions](../architecture/system-design.md#demonstration-business-schema-and-semantics).
There are four regions, three known customer segments plus nulls, recent
acquisition cohorts and customers with no captures. Fifteen complete months from
January 2025 through March 2026 include seasonal order volumes. Historical
discounted prices differ from product catalog prices. Every charged order has
USD 100 discounted line value; free orders have no payments. Failed/pending
payments and canceled uncharged orders are present. Some orders have multiple
captures; some multi-line refunds require largest-remainder cent tie-breaking.

Injected patterns are disclosed in the anomaly manifest:

- February 2026 captured revenue is USD 10,000; March is USD 8,500, a 15% decline.
  Latin America contributes the entire USD 1,500 volume difference. Other regions
  retain USD 2,500 each. This is a deliberately constructed decomposition, not
  evidence of causal drivers in a real organization.
- A February 28 order is captured exactly at March 1 midnight UTC. Using order
  dates instead of payment recognition produces a different answer.
- A USD 20 February-capture refund is recognized March 2. February refunds are
  USD 80, March refunds USD 120; net revenue is respectively USD 9,920 and
  USD 8,380. Net decline is not 15%. Monthly refunds are not a same-order-cohort
  refund rate. Distinct captured-order counts are 100 and 85, and captured AOV
  is USD 100 in each month despite multiple payment events.

The manifest's regional attribution uses `orders.region`. Customer profile
region is a separate field, not an interchangeable grouping definition.

Generation uses bounded integer/string/Decimal construction, not floating point,
the live clock or a version-dependent PRNG. The unsigned 32-bit seed deterministically
rotates purchasing-customer and product assignments; it does not randomize the
documented anomalies. Canonical sorted ASCII JSON stores money as strings and
dates/aware instants as ISO text. A golden SHA-256 pins default fixture rows:

```text
ddf568140f440be664ff4e74e7f81f256341021362325426b4ec64a54f6ab1a6
```

Changing released rows requires a new generator version and explicit reference
updates. The hash identifies the generated fixture, not an immutable database,
a signed execution approval or proof of result provenance.

## Explicit initialization

Use a **new, empty, dedicated** PostgreSQL database whose name begins
`querypilot_demo_`. Never use the control database, a customer database, a shared
source or production credentials. The command creates only a `commerce` schema
and refuses existing user objects; it never drops, truncates, replaces or
automatically repairs an existing dataset. A repeat invocation fails visibly.

For the existing local development Compose PostgreSQL only:

```powershell
docker compose exec -T postgres createdb -U querypilot querypilot_demo_local
```

Set `QUERYPILOT_DEMO_DATABASE_URL` through your local secret-aware environment
to that database's **native psycopg PostgreSQL URL**, using an authorized operator
with schema creation rights. Do not copy the asyncpg control URL, put credentials
in command arguments, commit them or print the environment. No default URL or
control-database fallback exists. Then:

```powershell
$env:QUERYPILOT_ENVIRONMENT = 'development'
uv run --no-sync python -m infrastructure.scripts.seed_demo --seed 1729
```

The CLI rejects missing/production/staging environment settings before connecting,
bounds the seed, applies a connection timeout and prints only the versioned
manifest. Initialization validates the database name and empty application-object
inventory, serializes concurrent initializers, applies statement/lock deadlines,
creates tables/checks/FKs/indexes, inserts rows and writes the manifest in one
transaction. A data failure rolls back schema, rows and permission changes.
Unconfirmed driver/commit failures do **not** claim a successful rollback or retry:
inspect the target through an authorized operator first. Error output omits
connection details.

## Reader permissions and boundaries

The initializer revokes PUBLIC database CREATE/TEMPORARY, public-schema CREATE,
and commerce-schema/table rights. It does not create login credentials, grant an
application role access or reuse the control-plane runtime role. The initializing
owner is **not** a safe analytical credential. Provision a separate non-owner
reader with no superuser, database/role creation or BYPASSRLS privileges; grant
only schema usage and SELECT on the five business tables, not `seed_manifest`.
Apply real secret delivery and the transport/egress policy before any future
application connection. A SELECT-only role is not by itself complete query safety.

This synthetic source is isolated by its dedicated database, not guessed row
filters in shared customer tables. The developer initializer is separate from
the production connector boundary; it is not evidence that operator-supplied URLs
are suitable for application source access. Loopback/private admission rules are
unchanged. There is no automatic Compose/API/worker seed or production mode.

Actual PostgreSQL tests compare every loaded row, independently calculate the
recognition/region references, expose naive payment/item join fan-out, deny an
ungranted/SELECT-only role's writes/DDL/temp access, preserve occupied databases,
exercise rollback/concurrent initialization, and execute the operator command.
These fixtures enable later reference SQL/evaluation work; a 100-case benchmark,
source catalog, runtime runner and grounded user-facing analytics remain absent.

All eight PostgreSQL cases and the complete regression gate passed in
[actual acceptance](https://github.com/om306316/QueryPilot/actions/runs/47417982643)
at `e2ab99eb2b0a3de1a4b3e675d9747c76653fa7cb`; the run passed 346 backend/AI
cases plus frontend/Compose/Chromium checks. The local host did not run PostgreSQL.
