import { z } from "zod";
import { responseMeta } from "./contracts";

const identifier = z.string().regex(/^[A-Za-z_][A-Za-z0-9_]{0,62}$/);
const key = z.string().regex(/^[a-z][a-z0-9_]{0,62}$/);
const approved = z.object({
  version: z.object({
    id: z.uuid(), source_id: z.uuid(), catalog_version_id: z.uuid(), key,
    revision: z.number().int().min(1).max(20),
    created_at: z.iso.datetime({ offset: true }),
  }).strict(),
  approval_id: z.uuid(),
  definition: z.object({
    format_version: z.literal(1), key, description: z.string().min(1).max(512),
    relation: z.object({ schema: identifier, table: identifier }).strict(),
    grain: z.array(identifier).min(1).max(8), date_column: identifier,
    formula: z.discriminatedUnion("operator", [
      z.object({ operator: z.literal("sum"), column: identifier, currency_column: identifier,
        currency: z.string().regex(/^[A-Z]{3}$/) }).strict(),
      z.object({ operator: z.literal("count_rows") }).strict(),
    ]),
    dimensions: z.array(z.object({ name: key, column: identifier }).strict()).max(4),
    filters: z.array(z.object({ column: identifier, equals: z.string().min(1).max(128) }).strict()).max(4),
  }).strict(),
}).strict();

export type ApprovedMetric = z.infer<typeof approved>;

class MetricApiError extends Error {
  constructor(status: number) {
    super(status === 401 ? "Your session is no longer valid. Sign in again."
      : status === 403 ? "An approved metric and current source/column permission are required."
      : status === 404 ? "Semantic metric delivery is disabled."
      : "Semantic metric metadata is unavailable.");
  }
}

export function metricMessage(error: unknown): string {
  return error instanceof MetricApiError ? error.message : "Cannot reach the metric service or validate its definition.";
}

export function validMetricSelection(source: string, metric: string): boolean {
  return z.uuid().safeParse(source).success && key.safeParse(metric).success;
}

export async function readMetric(source: string, metric: string, signal: AbortSignal): Promise<ApprovedMetric> {
  if (!validMetricSelection(source, metric)) throw new Error("Invalid metric selection");
  const response = await fetch(`/api/v1/data-sources/${source}/metrics/${metric}`, {
    credentials: "same-origin", cache: "no-store", signal,
  });
  if (!response.ok) throw new MetricApiError(response.status);
  const value = z.object({ data: approved, meta: responseMeta }).parse(await response.json()).data;
  if (value.version.source_id.toLowerCase() !== source.toLowerCase()
    || value.version.key !== metric || value.definition.key !== metric) {
    throw new Error("Mismatched metric definition");
  }
  return value;
}
