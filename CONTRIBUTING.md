# Contributing

QueryPilot is under incremental implementation. Read the
[tracker](docs/IMPLEMENTATION_STATUS.md) and
[architecture](docs/architecture/system-design.md) before changing contracts.
All planned phases are approved, but each increment must satisfy its verification
gate. No pull request is required by the current assignment.

Use the [README](README.md) to install declared dependencies and run focused
checks. Keep route handlers thin, contracts typed, errors explicit, modules
bounded and authorization independent from model output. Add regression tests for
new behavior. Do not substitute SQLite tests for PostgreSQL security guarantees.

Regenerate OpenAPI and TypeScript definitions after changing public schemas.
After dependency changes, update lockfiles and regenerate runtime hashes:

```powershell
uv lock
uv export --frozen --no-dev --no-emit-project --format requirements-txt --output-file infrastructure\docker\requirements.lock --quiet
```

Do not commit `.env`, secrets, real customer data, dependency directories or
generated builds. Do not enable a product action until a real authorized backend
path exists. Record the exact files/checks/results and known limitations in the
tracker. Never mark skipped checks or authored CI jobs as passed.

The repository does not yet include a selected license. Obtain the owner's
license decision before assuming redistribution or contribution terms.
