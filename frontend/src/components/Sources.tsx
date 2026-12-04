import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router";
import { fetchPlatform } from "../services/platform";
import { authMessage, fetchIdentity } from "../services/auth";
import { fetchSources, revokeSource, sourceMessage, type SourceMetadata } from "../services/sources";
import { SourceCredentialForm } from "./SourceCredentialForm";
import { SourceGrants } from "./SourceGrants";
import { Button } from "./ui/button";

function SourceCard({ source, onSaved, queryScope }: { source: SourceMetadata; onSaved: () => void; queryScope: readonly string[] }) {
  const [editing, setEditing] = useState(false);
  const [grantsOpen, setGrantsOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => { pending.current?.abort(); }, []);
  async function revoke() {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true); setError(null);
    try {
      await revokeSource(source, controller.signal);
      if (!controller.signal.aborted) onSaved();
    } catch (failure) {
      if (!controller.signal.aborted) setError(`${sourceMessage(failure)} If uncertain, refresh before retrying.`);
    } finally {
      if (!controller.signal.aborted) setBusy(false);
      pending.current = null;
    }
  }
  return <article className="card">
    <h3>{source.name}</h3>
    <p>{source.revoked_at ? "Revoked" : "Unverified - no connection tested"}</p>
    <p>Source UUID: <code>{source.id}</code> / revision {source.revision}</p>
    {!source.revoked_at && <>
      <Button variant="outline" disabled={busy || editing || grantsOpen} onClick={() => { setEditing(true); }}>Rotate {source.name} credentials</Button>
      <Button variant="outline" disabled={busy || editing || grantsOpen} onClick={() => { void revoke(); }}>Revoke {source.name}</Button>
      <Button variant="outline" disabled={busy || editing} onClick={() => { setGrantsOpen(!grantsOpen); }}>{grantsOpen ? "Close source eligibility" : `Manage ${source.name} eligibility`}</Button>
      {editing && <SourceCredentialForm source={source} onSaved={() => { setEditing(false); onSaved(); }} onCancel={() => { setEditing(false); }} />}
      {grantsOpen && <SourceGrants source={source} queryScope={queryScope} />}
    </>}
    {error && <p role="alert">{error}</p>}
  </article>;
}

function SourceContent() {
  const client = useQueryClient();
  const [notice, setNotice] = useState(false);
  const identity = useQuery({ queryKey: ["identity"], queryFn: ({ signal }) => fetchIdentity(signal), retry: false });
  const current = identity.data;
  const scope = ["tenant", current?.user_id, current?.organization_id];
  const queryKey = [...scope, "sources"];
  const inventory = useQuery({
    queryKey, queryFn: ({ signal }) => fetchSources(signal), enabled: current?.role === "ADMIN", retry: false,
  });
  function saved() {
    setNotice(true);
    void client.invalidateQueries({ queryKey });
    void client.invalidateQueries({ queryKey: [...scope, "audit"] });
  }
  if (identity.isPending) return <p role="status">Checking your current session...</p>;
  if (identity.isError) return <p role="alert">{authMessage(identity.error)}</p>;
  if (!current) return <p>Sign in before managing sources. <Link to="/account">Open account</Link></p>;
  if (current.role !== "ADMIN") return <p role="status">Only current administrators can manage source credentials.</p>;
  return <>
    <section className="card">
      <h2>Register an unverified source</h2>
      <p>Synthetic development only. Registration stores encrypted credentials but does not resolve DNS,
        verify TLS, inspect permissions or connect. Queries remain disabled. Revocation does not erase retained encrypted versions.</p>
      {notice && <p role="status">Source metadata saved. No connection or query was executed.</p>}
      <SourceCredentialForm key={`${current.user_id}:${current.organization_id}`} onSaved={saved} />
    </section>
    <section>
      <div className="section-heading"><h2>Source inventory</h2>
        <Button variant="outline" disabled={inventory.isFetching} onClick={() => { void inventory.refetch(); }}>Refresh sources</Button></div>
      {inventory.isPending ? <p role="status">Loading sources...</p>
        : inventory.isError ? <p role="alert">{sourceMessage(inventory.error)}</p>
        : inventory.data.length === 0 ? <p>No registered sources.</p>
        : inventory.data.map((source) => <SourceCard key={`${source.id}:${source.revision}`} source={source} onSaved={saved} queryScope={["tenant", current.user_id, current.organization_id]} />)}
    </section>
  </>;
}

export function Sources() {
  const platform = useQuery({ queryKey: ["platform"], queryFn: ({ signal }) => fetchPlatform(signal), retry: false });
  return <div>
    <header className="page-heading"><div><p className="eyebrow">DATA SOURCES / DEVELOPMENT</p><h1>Credentials protected. Connections gated.</h1></div></header>
    {platform.isPending ? <p role="status">Checking source registration availability...</p>
      : platform.isError ? <p role="alert">Cannot determine source registration availability.</p>
      : !platform.data.source_registration_available ? <section className="card"><h2>Source registration is disabled</h2>
        <p>Requires development authentication, an explicit encryption key, restricted writer grants and an operator endpoint allowlist.</p></section>
      : <SourceContent />}
  </div>;
}
