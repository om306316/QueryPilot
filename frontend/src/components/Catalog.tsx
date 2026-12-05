import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { z } from "zod";
import { authMessage, fetchIdentity } from "../services/auth";
import { catalogMessage, fetchCatalog, type CatalogMetadata } from "../services/catalogs";
import { fetchPlatform } from "../services/platform";
import { Button } from "./ui/button";

function MetadataReader() {
  const [sourceId, setSourceId] = useState("");
  const [metadata, setMetadata] = useState<CatalogMetadata | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => { pending.current?.abort(); }, []);
  async function load() {
    if (pending.current) return;
    setMetadata(null); setError(null);
    const parsed = z.uuid().safeParse(sourceId);
    if (!parsed.success) { setError("Enter a valid source UUID."); return; }
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    try {
      const value = await fetchCatalog(parsed.data, controller.signal);
      if (!controller.signal.aborted) setMetadata(value);
    } catch (failure) {
      if (!controller.signal.aborted) setError(catalogMessage(failure));
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }
  return <section className="card">
    <h2>Read authorized catalog columns</h2>
    <p>Stored metadata only. A current catalog eligibility grant and column policy are required.
      Names and types are untrusted source metadata, not query approval or row access.</p>
    <form className="auth-form" onSubmit={(event) => { event.preventDefault(); void load(); }}>
      <label htmlFor="catalog-source">Catalog source UUID</label>
      <input id="catalog-source" autoComplete="off" value={sourceId} onChange={(event) => {
        pending.current?.abort(); pending.current = null;
        setBusy(false); setMetadata(null); setError(null); setSourceId(event.target.value);
      }} />
      <Button type="submit" disabled={busy}>{busy ? "Reading..." : "Read catalog"}</Button>
    </form>
    {error && <p role="alert">{error}</p>}
    {metadata && <div aria-label="Authorized catalog metadata">
      {metadata.relations.map((relation) => <section key={`${relation.name.schema}.${relation.name.table}`}>
        <h3>{relation.name.schema}.{relation.name.table}</h3>
        <ul>{relation.columns.map((column) => <li key={column.name}>
          <code>{column.name}</code>: {column.type_name} / {column.nullable ? "nullable" : "not nullable"}
        </li>)}</ul>
        {relation.primary_key.length > 0 && <p>Visible primary key: {relation.primary_key.join(", ")}</p>}
      </section>)}
      {metadata.references.map((reference, index) => <p key={index}>
        {reference.source.schema}.{reference.source.table} ({reference.source_columns.join(", ")})
        {" -> "}{reference.target.schema}.{reference.target.table} ({reference.target_columns.join(", ")})
        {" / "}{reference.validated ? "source constraint validated" : "source constraint not validated"}
      </p>)}
      <p>Only policy-selected columns and fully visible keys are shown. No data rows or SQL were requested.</p>
    </div>}
  </section>;
}

function SignedInCatalog() {
  const identity = useQuery({
    queryKey: ["identity"], queryFn: ({ signal }) => fetchIdentity(signal), retry: false,
  });
  if (identity.isPending) return <p role="status">Checking your current session...</p>;
  if (identity.isError) return <p role="alert">{authMessage(identity.error)}</p>;
  if (!identity.data) return <p>Sign in before reading catalog metadata. <Link to="/account">Open account</Link></p>;
  return <MetadataReader key={`${identity.data.user_id}:${identity.data.organization_id}`} />;
}

export function Catalog() {
  const platform = useQuery({
    queryKey: ["platform"], queryFn: ({ signal }) => fetchPlatform(signal), retry: false,
  });
  return <div>
    <header className="page-heading"><div><p className="eyebrow">CATALOG / DEVELOPMENT</p>
      <h1>Explicit columns. No implicit access.</h1></div></header>
    {platform.isPending ? <p role="status">Checking catalog metadata availability...</p>
      : platform.isError ? <p role="alert">Cannot determine catalog metadata availability.</p>
      : !platform.data.catalog_metadata_available ? <section className="card">
        <h2>Catalog metadata delivery is disabled</h2>
        <p>Requires explicit development activation, a metadata-only runtime role and current source/column grants.
          Native discovery, analytical execution and model egress remain disabled.</p>
      </section> : <SignedInCatalog />}
  </div>;
}
