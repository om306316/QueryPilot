import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery } from "@tanstack/react-query";
import { FileDown, Search, Sparkles } from "lucide-react";
import { useState } from "react";
import { useForm } from "react-hook-form";
import {
  Bar, BarChart, CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import {
  analyzeDemo, demoQuestion, evidenceReport, fetchDemoCatalog, resultCsv,
  type DemoAnalysis, type DemoInput, type DemoQuery,
} from "../services/showcase";
import { Button } from "./ui/button";

const money = new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" });
const usd = (cents: number) => money.format(cents / 100);

function download(name: string, text: string, type: string) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  URL.revokeObjectURL(url);
}

function ResultTable({ query }: { query: DemoQuery }) {
  return <div className="table-scroll"><table>
    <caption>{query.label} / {query.rows.length} executed rows. Amounts displayed in USD; CSV preserves cents.</caption>
    <thead><tr>{query.columns.map((name) => <th key={name} scope="col">{name.replaceAll("_", " ")}</th>)}</tr></thead>
    <tbody>{query.rows.map((row, index) => <tr key={index}>
      {query.columns.map((name) => <td key={name}>{
        row[name] == null ? "NULL" : name.endsWith("_cents") && typeof row[name] === "number"
          ? usd(row[name]) : String(row[name])
      }</td>)}
    </tr>)}</tbody>
  </table></div>;
}

function ResultChart({ result }: { result: DemoAnalysis }) {
  if (!result.chart || !result.queries[0]) return null;
  const spec = result.chart;
  const common = <>
    <CartesianGrid stroke="var(--cp-border)" vertical={false} />
    <XAxis dataKey={spec.x} tick={{ fill: "var(--cp-text-muted)", fontSize: 11 }} stroke="var(--cp-border)" />
    <YAxis width={86} tick={{ fill: "var(--cp-text-muted)", fontSize: 11 }} stroke="var(--cp-border)"
      tickFormatter={(value: number) => spec.unit === "USD cents" ? usd(value) : String(value)} />
    <Tooltip contentStyle={{ background: "var(--cp-surface)", borderColor: "var(--cp-border)", color: "var(--cp-text)" }}
      formatter={(value) => typeof value === "number" ? spec.unit === "USD cents" ? usd(value) : value : String(value)} />
  </>;
  return <figure className="demo-chart" aria-label="Executed result chart">
    <ResponsiveContainer width="100%" height={300} minWidth={0}>
      {spec.kind === "line" ? <LineChart data={result.queries[0].rows} accessibilityLayer>
        {common}<Line dataKey={spec.y} name={result.metric} type="linear" stroke="var(--cp-accent)" strokeWidth={2} isAnimationActive={false} />
      </LineChart> : <BarChart data={result.queries[0].rows} accessibilityLayer>
        {common}<Bar dataKey={spec.y} name={result.metric} fill="var(--cp-accent)" radius={[4, 4, 0, 0]} isAnimationActive={false} />
      </BarChart>}
    </ResponsiveContainer>
    <figcaption>Actual SQL results / {spec.unit === "USD cents" ? "USD" : "count"} / synthetic data</figcaption>
  </figure>;
}

export function Showcase() {
  const catalog = useQuery({ queryKey: ["demo-catalog"], queryFn: ({ signal }) => fetchDemoCatalog(signal), retry: false });
  const [history, setHistory] = useState<string[]>([]);
  const form = useForm<DemoInput>({
    resolver: zodResolver(demoQuestion),
    defaultValues: { question: "Why did captured revenue decline last month?", metric: "captured" },
  });
  const analysis = useMutation({
    mutationFn: analyzeDemo,
    onSuccess: (result) => setHistory((current) => [result.question, ...current.filter((item) => item !== result.question)].slice(0, 5)),
  });
  const result = analysis.data;
  function ask(question: string) {
    form.setValue("question", question);
    void form.handleSubmit((input) => analysis.mutate(input))();
  }
  return <section className="showcase">
    <header className="page-heading">
      <div><p className="eyebrow">SYNTHETIC COMMERCE / ANALYST SHOWCASE</p><h1>Ask a question. Follow the evidence.</h1></div>
      <span className="badge"><Sparkles size={14} aria-hidden />Demo, not production</span>
    </header>
    <p className="demo-intro">Explore a reproducible commerce dataset with real read-only SQL, charts and exportable evidence.
      Curated deterministic planner / no LLM, API key or customer database.</p>
    {catalog.isPending && <p role="status">Loading the synthetic catalog...</p>}
    {catalog.isError && <section className="card" role="alert"><h2>Showcase unavailable</h2>
      <p>{catalog.error.message}</p><Button variant="outline" onClick={() => { void catalog.refetch(); }}>Retry catalog</Button>
    </section>}
    {catalog.data && <>
      <section className="demo-kpis" aria-label="March 2026 synthetic metrics">
        <article className="card"><p className="eyebrow">MARCH CAPTURED REVENUE</p><h2>{usd(catalog.data.captured_revenue_cents)}</h2><p>Successful captures / USD</p></article>
        <article className="card"><p className="eyebrow">MARCH NET REVENUE</p><h2>{usd(catalog.data.net_revenue_cents)}</h2><p>Captures less recognized refunds</p></article>
        <article className="card"><p className="eyebrow">SYNTHETIC CUSTOMERS</p><h2>{catalog.data.customers}</h2><p>Five related commerce tables</p></article>
      </section>
      <section className="card demo-ask">
        <form onSubmit={form.handleSubmit((input) => analysis.mutate(input))}>
          <label htmlFor="demo-question">Your business question</label>
          <textarea id="demo-question" rows={3} maxLength={500} {...form.register("question")}
            aria-invalid={!!form.formState.errors.question} disabled={analysis.isPending} />
          {form.formState.errors.question && <p className="field-error" role="alert">{form.formState.errors.question.message}</p>}
          <div className="demo-form-actions">
            <label>Default revenue definition <select {...form.register("metric")} disabled={analysis.isPending}>
              <option value="captured">Captured revenue</option><option value="net">Net revenue</option>
            </select></label>
            <Button type="submit" disabled={analysis.isPending}><Search size={16} aria-hidden />
              {analysis.isPending ? "Running read-only SQL..." : "Analyze question"}
            </Button>
          </div>
        </form>
        <p>Fixed clock: 1 April 2026 UTC. “Last month” is March versus February.
          An explicit captured/net phrase overrides the default definition.</p>
        <div className="demo-prompts" aria-label="Suggested questions">
          {catalog.data.prompts.map((prompt) => <Button key={prompt} variant="outline" disabled={analysis.isPending} onClick={() => ask(prompt)}>{prompt}</Button>)}
        </div>
      </section>
      {analysis.isError && <p role="alert" className="field-error">{analysis.error.message}</p>}
      {result && !analysis.isPending && !analysis.isError && <section className="card demo-answer" aria-live="polite">
        <div className="section-heading"><div>
          <p className="eyebrow">{result.status === "answered" ? "RESULT-BACKED ANSWER" : "CLARIFICATION NEEDED"}</p>
          <h2>{result.question}</h2></div>
          {result.status === "answered" && <Button variant="outline" onClick={() => download("querypilot-evidence.md", evidenceReport(result), "text/markdown;charset=utf-8")}>
            <FileDown size={16} aria-hidden />Export report</Button>}
        </div>
        <p className="demo-summary">{result.answer}</p>
        <p>{result.planner} / SQLite / {result.elapsed_ms.toFixed(1)} ms / metric: {result.metric}</p>
        <ResultChart result={result} />
        {result.queries.map((query) => <section className="demo-evidence" key={query.label}>
          <ResultTable query={query} />
          <div className="section-heading"><details><summary>SQL and bound parameters / {query.label}</summary>
            <pre>{query.sql}</pre><pre>{JSON.stringify(query.parameters, null, 2)}</pre>
          </details><Button variant="outline" onClick={() => download("querypilot-results.csv", resultCsv(query), "text/csv;charset=utf-8")}>Export CSV</Button></div>
        </section>)}
        <details className="demo-caveats" open><summary>Sources and limitations</summary>
          <ul>{result.caveats.map((note) => <li key={note}>{note}</li>)}</ul>
          <p>Source: commerce-v1 / seed 1729 / clock {result.reference_clock}</p>
          <code className="demo-hash">Fixture SHA-256: {result.dataset_sha256}</code>
        </details>
      </section>}
      <section className="card demo-catalog"><details><summary>Synthetic schema and metric definitions</summary>
        <p>Captured revenue: captured payments. Net revenue: captures minus refunds.
          Pending/failed payments do not count. USD integer cents; UTC payment-date recognition.</p>
        {Object.entries(catalog.data.tables).map(([name, columns]) => <p key={name}>
          <strong>commerce.{name}</strong> / {catalog.data?.row_counts[name]} fixture rows<br /><code>{columns.join(", ")}</code>
        </p>)}
        <p>Only curated aggregate SELECT recipes are supported. Custom SQL, filters, dates, forecasts and private details return clarification.</p>
      </details></section>
      {history.length > 0 && <section className="demo-history"><h2>Recent questions</h2>
        <p>This browser session only; selecting a question executes it again.</p>
        <div className="demo-prompts">{history.map((question) => <Button key={question} variant="outline" disabled={analysis.isPending} onClick={() => ask(question)}>{question}</Button>)}</div>
      </section>}
    </>}
  </section>;
}
