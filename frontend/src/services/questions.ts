import { z } from "zod";
import { fetchCsrfToken } from "./auth";
import { responseMeta } from "./contracts";

const receipt = z.object({
  id: z.uuid(), created_at: z.iso.datetime({ offset: true }), state: z.literal("stored_only"),
});
export type QuestionReceipt = z.infer<typeof receipt>;

class QuestionApiError extends Error {
  constructor(status: number) {
    super(status === 401 ? "Your session is no longer valid. Sign in again."
      : status === 403 ? "Current session or mutation authorization denied this submission."
      : status === 404 ? "Protected question submission is disabled."
      : status === 409 ? "The protected question storage limit has been reached."
      : status === 422 ? "The question text is invalid or exceeds the supported bounds."
      : status === 429 ? "Too many submissions. Wait before trying again."
      : "Protected question storage is unavailable.");
  }
}

export function questionMessage(error: unknown): string {
  return error instanceof QuestionApiError ? error.message
    : "Cannot reach the question service or validate its receipt.";
}

export async function submitQuestion(question: string, signal: AbortSignal): Promise<QuestionReceipt> {
  const csrf = await fetchCsrfToken(signal);
  const response = await fetch("/api/v1/questions", {
    method: "POST", credentials: "same-origin", signal, cache: "no-store",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
    body: JSON.stringify({ question }),
  });
  if (!response.ok) throw new QuestionApiError(response.status);
  return z.object({ data: receipt, meta: responseMeta }).parse(await response.json()).data;
}
