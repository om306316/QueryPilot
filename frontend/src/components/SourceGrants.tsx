import { useEffect, useId, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { fetchMembers, organizationMessage } from "../services/organization";
import { changeSourceGrant, fetchSourceGrants, sourceMessage, type SourceGrantInput, type SourceMetadata } from "../services/sources";
import { Button } from "./ui/button";

export function SourceGrants({ source, queryScope }: { source: SourceMetadata; queryScope: readonly string[] }) {
  const id = useId();
  const client = useQueryClient();
  const [memberId, setMemberId] = useState("");
  const [scope, setScope] = useState<SourceGrantInput["scope"]>("catalog.read");
  const [enabled, setEnabled] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => { pending.current?.abort(); }, []);
  const grantKey = [...queryScope, "source-grants", source.id];
  const memberKey = [...queryScope, "members"];
  const grants = useQuery({ queryKey: grantKey, queryFn: ({ signal }) => fetchSourceGrants(source.id, signal), retry: false });
  const members = useQuery({ queryKey: memberKey, queryFn: ({ signal }) => fetchMembers(signal), retry: false });

  async function submit() {
    if (pending.current) return;
    const member = members.data?.items.find((item) => item.id === memberId);
    if (!member || !grants.data) {
      setError("Refresh eligibility and select a member from the current preview.");
      return;
    }
    const existing = grants.data.find((grant) => grant.membership_id === member.id && grant.scope === scope);
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true); setError(null); setSaved(false);
    try {
      await changeSourceGrant(source.id, {
        membership_id: member.id, scope, enabled,
        expected_revision: existing?.revision ?? 0,
        expected_membership_revision: member.revision,
        expected_source_revision: source.revision,
      }, controller.signal);
      if (!controller.signal.aborted) {
        setSaved(true);
        void client.invalidateQueries({ queryKey: grantKey });
        void client.invalidateQueries({ queryKey: [...queryScope, "audit"] });
      }
    } catch (failure) {
      if (!controller.signal.aborted) setError(`${sourceMessage(failure)} Refresh eligibility before retrying; no change is retried automatically.`);
    } finally {
      if (!controller.signal.aborted) setBusy(false);
      pending.current = null;
    }
  }
  return <section aria-label={`Eligibility for ${source.name}`}>
    <h4>Explicit source eligibility</h4>
    <p>These settings do not connect a source, grant table/column access, or enable queries.
      Stored enabled flags are not effective-access guarantees. Credential or membership changes require explicit reapproval.</p>
    <Button variant="outline" disabled={busy || grants.isFetching || members.isFetching} onClick={() => {
      setSaved(false);
      void grants.refetch(); void members.refetch();
    }}>Refresh eligibility</Button>
    {grants.isPending || members.isPending ? <p role="status">Loading eligibility and member preview...</p>
      : grants.isError ? <p role="alert">{sourceMessage(grants.error)}</p>
      : members.isError ? <p role="alert">{organizationMessage(members.error)}</p>
      : <>
        {members.data.has_more && <p role="status">Only a member preview is listed, not all organization members.</p>}
        <form className="auth-form" onSubmit={(event) => { event.preventDefault(); void submit(); }}>
          <fieldset className="credentials" disabled={busy || grants.isFetching || members.isFetching}>
            <legend>Change stored eligibility</legend>
            <label htmlFor={`${id}-member`}>Source member</label>
            <select id={`${id}-member`} required value={memberId} onChange={(event) => {
              const value = event.target.value;
              setMemberId(value);
              setEnabled(grants.data.find((grant) => grant.membership_id === value && grant.scope === scope)?.enabled ?? true);
            }}>
              <option value="">Select a member from the preview</option>
              {members.data.items.map((member) => <option key={member.id} value={member.id}>
                {member.id} / {member.role}{member.enabled ? "" : " / disabled"}
              </option>)}
            </select>
            <label htmlFor={`${id}-scope`}>Eligibility scope</label>
            <select id={`${id}-scope`} value={scope} onChange={(event) => {
              const value = event.target.value;
              if (value === "catalog.read" || value === "query.execute") {
                setScope(value);
                setEnabled(grants.data.find((grant) => grant.membership_id === memberId && grant.scope === value)?.enabled ?? true);
              }
            }}>
              <option value="catalog.read">Catalog read eligibility</option>
              <option value="query.execute">Query eligibility (execution disabled)</option>
            </select>
            <label htmlFor={`${id}-enabled`}><input id={`${id}-enabled`} type="checkbox" checked={enabled} onChange={(event) => { setEnabled(event.target.checked); }} />Stored enabled setting</label>
            <Button type="submit">{busy ? "Saving eligibility..." : "Save source eligibility"}</Button>
          </fieldset>
        </form>
        {grants.data.length === 0 ? <p>No explicit source eligibility records.</p>
          : <ul>{grants.data.map((grant) => {
            const member = members.data.items.find((item) => item.id === grant.membership_id);
            const stale = grant.source_revision !== source.revision
              || (member !== undefined && (grant.membership_revision !== member.revision || !member.enabled));
            return <li key={grant.id}>
              <code>{grant.membership_id}</code> / {grant.scope} / grant revision {grant.revision}:{" "}
              {!grant.enabled ? "Stored disabled" : stale ? "Stale - reapproval required"
                : "Stored enabled - effective access rechecked by server"}
            </li>;
          })}</ul>}
      </>}
    {saved && <p role="status">Eligibility metadata saved. No source connection or query was executed.</p>}
    {error && <p role="alert">{error}</p>}
  </section>;
}
