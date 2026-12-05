import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { authMessage, fetchIdentity } from "../services/auth";
import { metricMessage, readMetric, validMetricSelection, type ApprovedMetric } from "../services/metrics";
import { fetchPlatform } from "../services/platform";
import { Button } from "./ui/button";

function MetricReader() {
  const [source, setSource] = useState("");
  const [key, setKey] = useState("");
  const [value, setValue] = useState<ApprovedMetric | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => { pending.current?.abort(); }, []);
  function clear() {
    pending.current?.abort(); pending.current = null;
    setValue(null); setError(null); setBusy(false);
  }
  async function read() {
    if (pending.current) return;
    setValue(null); setError(null);
    if (!validMetricSelection(source, key)) {
      setError("Enter a source UUID and a lowercase metric key."); return;
    }
    const controller = new AbortController();
    pending.current = controller; setBusy(true);
    try {
      const next = await readMetric(source, key, controller.signal);
      if (!controller.signal.aborted) setValue(next);
    } catch (failure) {
      if (!controller.signal.aborted) setError(metricMessage(failure));
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        if (!controller.signal.aborted) setBusy(false);
      }
    }
  }
  return <section className="card">
    <h2>Read an approved metric</h2>
    <p>Metadata only. Exact administrator approval and current selected-column access are required.
      No formula is executed and no metadata is sent to a model.</p>
    <form className="auth-form" onSubmit={(event) => { event.preventDefault(); void read(); }}>
      <label htmlFor="metric-source">Metric source UUID</label>
      <input id="metric-source" autoComplete="off" value={source} onChange={(event) => { clear(); setSource(event.target.value); }} />
      <label htmlFor="metric-key">Metric key</label>
      <input id="metric-key" autoComplete="off" value={key} onChange={(event) => { clear(); setKey(event.target.value); }} />
      <Button type="submit" disabled={busy}>{busy ? "Reading..." : "Read approved metric"}</Button>
    </form>
    {error && <p role="alert">{error}</p>}
    {value && <article aria-label="Approved metric definition">
      <h3>{value.definition.key}</h3>
      <p>{value.definition.description}</p>
      <p>Revision {value.version.revision}. Catalog: <code>{value.version.catalog_version_id}</code>.
        Approval: <code>{value.approval_id}</code>.</p>
      <p>Relation: {value.definition.relation.schema}.{value.definition.relation.table}.
        Grain: {value.definition.grain.join(", ")}. Date basis: {value.definition.date_column}.</p>
      <p>{value.definition.formula.operator === "sum"
        ? `Sum of ${value.definition.formula.column}; ${value.definition.formula.currency_column} equals ${value.definition.formula.currency}.`
        : "Count source rows; not monetary revenue."}</p>
      {value.definition.dimensions.map((dimension) => <p key={dimension.name}>Dimension {dimension.name}: {dimension.column}</p>)}
      {value.definition.filters.map((filter) => <p key={filter.column}>Filter {filter.column} equals {filter.equals}</p>)}
      <p>No query or analytical result has been generated.</p>
    </article>}
  </section>;
}

function SignedInMetrics() {
  const identity = useQuery({
    queryKey: ["identity"], queryFn: ({ signal }) => fetchIdentity(signal), retry: false,
  });
  if (identity.isPending) return <p role="status">Checking your current session...</p>;
  if (identity.isError) return <p role="alert">{authMessage(identity.error)}</p>;
  if (!identity.data) return <p>Sign in to inspect metrics. <Link to="/account">Open account</Link></p>;
  return <MetricReader key={`${identity.data.user_id}:${identity.data.organization_id}`} />;
}

export function Metrics() {
  const platform = useQuery({
    queryKey: ["platform"], queryFn: ({ signal }) => fetchPlatform(signal), retry: false,
  });
  return <div>
    <header className="page-heading"><div><p className="eyebrow">SEMANTIC CATALOG / DEVELOPMENT</p>
      <h1>Business meaning. Explicitly approved.</h1></div></header>
    {platform.isPending ? <p role="status">Checking semantic catalog availability...</p>
      : platform.isError ? <p role="alert">Cannot determine metric delivery availability.</p>
      : !platform.data.semantic_catalog_available ? <section className="card">
        <h2>Semantic metric delivery is disabled</h2>
        <p>Requires explicit development activation and current source/column permissions.
          Analytics and model dispatch remain disabled.</p>
      </section> : <SignedInMetrics />}
  </div>;
}
