import { z } from "zod";
import { responseMeta } from "./contracts";

export const demoQuestion = z.object({
  question: z.string().trim().min(3, "Enter a question.").max(500, "Use at most 500 characters."),
  metric: z.enum(["captured", "net"]),
});
const cell = z.union([z.string(), z.number().int(), z.null()]);
const query = z.object({
  label: z.string(), sql: z.string(), parameters: z.record(z.string(), z.string()),
  columns: z.array(z.string()), rows: z.array(z.record(z.string(), cell)).max(24),
});
const analysis = z.object({
  mode: z.literal("synthetic_showcase"),
  planner: z.literal("curated deterministic planner"),
  question: z.string(), status: z.enum(["answered", "needs_clarification"]),
  answer: z.string(), metric: z.string(), queries: z.array(query),
  chart: z.object({
    kind: z.enum(["bar", "line"]), x: z.string(), y: z.string(),
    unit: z.enum(["USD cents", "count"]),
  }).nullable(),
  caveats: z.array(z.string()), elapsed_ms: z.number().nonnegative(),
  dataset_sha256: z.string().regex(/^[a-f0-9]{64}$/), reference_clock: z.string(),
});
const catalog = z.object({
  mode: z.literal("synthetic_showcase"), name: z.string(), dialect: z.literal("sqlite"),
  planner: z.string(), reference_clock: z.string(), dataset_sha256: z.string(),
  tables: z.record(z.string(), z.array(z.string())),
  row_counts: z.record(z.string(), z.number().int().nonnegative()), prompts: z.array(z.string()),
  captured_revenue_cents: z.number().int(), net_revenue_cents: z.number().int(),
  customers: z.number().int(),
});

export type DemoInput = z.infer<typeof demoQuestion>;
export type DemoAnalysis = z.infer<typeof analysis>;
export type DemoQuery = z.infer<typeof query>;

export async function fetchDemoCatalog(signal?: AbortSignal) {
  const response = await fetch("/api/v1/demo/catalog", { signal, credentials: "same-origin" });
  if (!response.ok) throw new Error(
    "Synthetic showcase is unavailable. Start the standalone showcase API or enable QUERYPILOT_SHOWCASE_ENABLED in the development backend.",
  );
  return z.object({ data: catalog, meta: responseMeta }).parse(await response.json()).data;
}

export async function analyzeDemo(input: DemoInput): Promise<DemoAnalysis> {
  const response = await fetch("/api/v1/demo/analyze", {
    method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(demoQuestion.parse(input)),
  });
  if (!response.ok) throw new Error("The demo analysis failed. No answer or successful execution is assumed.");
  return z.object({ data: analysis, meta: responseMeta }).parse(await response.json()).data;
}

export function resultCsv(result: DemoQuery): string {
  const quote = (value: string | number | null | undefined) => {
    let text = value == null ? "" : String(value);
    if (typeof value === "string" && /^[=+\-@\t\r]/.test(text)) text = `'${text}`;
    return `"${text.replaceAll('"', '""')}"`;
  };
  return [result.columns.map(quote).join(","),
    ...result.rows.map((row) => result.columns.map((name) => quote(row[name])).join(",")),
  ].join("\r\n");
}

export function evidenceReport(result: DemoAnalysis): string {
  return [
    "# QueryPilot synthetic analysis", "", `Question: ${result.question}`, "",
    result.answer, "", `Planner: ${result.planner}. Dialect: SQLite.`,
    `Metric: ${result.metric}. Amount columns ending in _cents are integer USD cents.`,
    `Reference clock: ${result.reference_clock}`, `Fixture SHA-256: ${result.dataset_sha256}`,
    "", ...result.caveats.map((note) => `- ${note}`),
    ...result.queries.flatMap((item) => [
      "", `## ${item.label}`, "", "```sql", item.sql, "```", "",
      `Bindings: ${JSON.stringify(item.parameters)}`, "", "```csv", resultCsv(item), "```",
    ]),
  ].join("\n");
}
