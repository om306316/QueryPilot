# Explicit source eligibility grants

Source grants are a necessary authorization input, **not permission to execute
arbitrary SQL or connect an unverified source**. No analytical route or runner is
enabled. Column/object authorization, trusted catalogs, source-enforced row
isolation and executable artifacts remain separate required gates. The separate
[internal column-policy service](catalog-columns.md) now implements filtered
metadata authorization, not query execution.

The gated development source API provides administrator-only
`GET/POST /api/v1/data-sources/{source_id}/grants`. Grants bind one same-tenant
membership and source to either `catalog.read` or `query.execute`. Neither scope
implies the other. Even an organization administrator requires an explicit grant
for source-use eligibility; source-management permission alone is insufficient.
Viewer roles cannot receive/use query eligibility. Existing read-only API keys
cannot manage or use these grants; no source-key scope is introduced.

POST requires the observed source revision, target membership revision and grant
revision (zero only for a new subject/scope pair). Mutations serialize on the same
organization lock as source and membership changes. Revision conflicts never
silently rebind permission to changed credentials or membership state. A source
has at most 1,000 grant records, including disabled records; inventory fails
explicitly rather than silently truncating if an out-of-band writer exceeds it.
There is no delete/reset quota shortcut.

Forced RLS and composite foreign keys enforce same-organization source/member
ownership independently of HTTP selectors. Grant changes and the actor's audit
event commit together. The restricted writer needs only:

```sql
GRANT SELECT, INSERT ON source_grants TO querypilot_api;
GRANT UPDATE (enabled, revision, membership_revision, source_revision)
  ON source_grants TO querypilot_api;
```

Use the actual restricted role name; never use an owner/BYPASSRLS identity.

The internal `SourceGrantService.authorize` rechecks the live user, membership,
credential ceiling, source revocation and enabled grant. Captured membership and
source revisions must still match. Any membership update (including disable and
reenable or a role change) or source credential replacement invalidates existing
grants until an administrator explicitly rebinds them with current revisions.
Revoking an already stale grant is allowed for disabled members, but active
grants cannot be issued to disabled users/members. Revoked sources remain denied.

`enabled` in the metadata response is a stored setting, **not an effective-access
claim**: a grant may be stale or its target user disabled. The internal returned
`SourceAccessFence` is an immutable observation, not a signed executable approval.
Any future catalog/query action must reauthorize at its actual use boundary and
enforce its own object/column/row policy, versions and resource ceilings.

The development `/sources` screen provides grant administration for members in
the actual bounded organization preview; it explicitly warns when that preview
is incomplete. It displays stored disabled/stale/enabled settings without claiming
effective access. Requests use the observed source/member/grant revisions and
never automatically retry an uncertain change. Report-specific grants are not
implemented. PostgreSQL acceptance tests cover
tenant/FK/RLS enforcement, explicit scopes, revision invalidation, disabled-member
revocation, administrator/key ceilings, audit rollback, concurrent creation and
the exact record quota. Component/browser cases cover revision requests, stale
display, revocation and failure handling. Record real acceptance only after
observing CI.

Actual PostgreSQL, metadata HTTP and connected Chromium acceptance passed in
[run 47407816056](https://github.com/om306316/QueryPilot/actions/runs/47407816056).
The browser created eligibility, observed it become stale after credential
replacement and explicitly disabled it; no query or source connection ran.
