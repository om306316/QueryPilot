import { z } from "zod";
import { responseMeta } from "./contracts";

const relationName = z.object({ schema: z.string().max(63), table: z.string().max(63) });
const catalogMetadata = z.object({
  relations: z.array(z.object({
    name: relationName,
    columns: z.array(z.object({
      name: z.string().max(63), type_name: z.string().max(256), nullable: z.boolean(),
    })).min(1).max(512),
    primary_key: z.array(z.string().max(63)).max(512),
  })).min(1).max(32),
  references: z.array(z.object({
    source: relationName, source_columns: z.array(z.string().max(63)).max(512),
    target: relationName, target_columns: z.array(z.string().max(63)).max(512),
    validated: z.boolean(),
  })).max(128),
}).refine((value) => value.relations.reduce((sum, row) => sum + row.columns.length, 0) <= 2048);

export type CatalogMetadata = z.infer<typeof catalogMetadata>;

class CatalogApiError extends Error {
  constructor(status: number) {
    super(status === 401 ? "Your session is no longer valid. Sign in again."
      : status === 403 ? "Current catalog eligibility and an explicit column policy are required."
      : status === 404 ? "Catalog metadata delivery is disabled."
      : status === 409 ? "Catalog authority changed. Refresh before trying again."
      : status === 429 ? "Too many requests. Wait before trying again."
      : "Catalog metadata is unavailable.");
  }
}

export function catalogMessage(error: unknown): string {
  return error instanceof CatalogApiError ? error.message
    : "Cannot reach the catalog service or validate its response.";
}

export async function fetchCatalog(sourceId: string, signal: AbortSignal): Promise<CatalogMetadata> {
  const id = z.uuid().parse(sourceId);
  const response = await fetch(`/api/v1/data-sources/${encodeURIComponent(id)}/catalog`, {
    signal, credentials: "same-origin", cache: "no-store",
  });
  if (!response.ok) throw new CatalogApiError(response.status);
  return z.object({ data: catalogMetadata, meta: responseMeta }).parse(await response.json()).data;
}
