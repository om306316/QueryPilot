import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { authMessage, fetchIdentity } from "../services/auth";
import { fetchPlatform } from "../services/platform";
import { questionMessage, submitQuestion, type QuestionReceipt } from "../services/questions";
import { Button } from "./ui/button";

function QuestionForm() {
  const [question, setQuestion] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<QuestionReceipt | null>(null);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => { pending.current?.abort(); }, []);
  async function submit() {
    if (pending.current) return;
    setError(null); setReceipt(null);
    if (!question.trim() || question.length > 8192) {
      setError("Enter a nonempty question of at most 8192 characters."); return;
    }
    const text = question;
    setQuestion("");
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    try {
      const value = await submitQuestion(text, controller.signal);
      if (!controller.signal.aborted) setReceipt(value);
    } catch (failure) {
      if (!controller.signal.aborted) setError(
        `${questionMessage(failure)} Not retried automatically; a lost response may have stored the input.`,
      );
    } finally {
      if (!controller.signal.aborted) setBusy(false);
      pending.current = null;
    }
  }
  return <section className="card">
    <h2>Store a protected question</h2>
    <p>Synthetic development only. This stores an encrypted input, not an analytical job.
      No question is sent to a model or source; no answer is generated.
      Immutable storage is limited to 100 inputs per member, with no deletion shortcut.</p>
    <form className="auth-form" onSubmit={(event) => { event.preventDefault(); void submit(); }}>
      <label htmlFor="protected-question">Protected question</label>
      <textarea id="protected-question" maxLength={8192} autoComplete="off"
        value={question} disabled={busy} onChange={(event) => { setQuestion(event.target.value); setReceipt(null); }} />
      <Button type="submit" disabled={busy}>{busy ? "Storing..." : "Store encrypted input"}</Button>
    </form>
    {error && <p role="alert">{error}</p>}
    {receipt && <p role="status">Input stored only. Receipt: <code>{receipt.id}</code>.
      No model call or query was executed.</p>}
  </section>;
}

function SignedInQuestions() {
  const identity = useQuery({
    queryKey: ["identity"], queryFn: ({ signal }) => fetchIdentity(signal), retry: false,
  });
  if (identity.isPending) return <p role="status">Checking your current session...</p>;
  if (identity.isError) return <p role="alert">{authMessage(identity.error)}</p>;
  if (!identity.data) return <p>Sign in before storing questions. <Link to="/account">Open account</Link></p>;
  return <QuestionForm key={`${identity.data.user_id}:${identity.data.organization_id}`} />;
}

export function Questions() {
  const platform = useQuery({
    queryKey: ["platform"], queryFn: ({ signal }) => fetchPlatform(signal), retry: false,
  });
  return <div>
    <header className="page-heading"><div><p className="eyebrow">PROTECTED INPUT / DEVELOPMENT</p>
      <h1>Stored securely. Not silently dispatched.</h1></div></header>
    {platform.isPending ? <p role="status">Checking protected input availability...</p>
      : platform.isError ? <p role="alert">Cannot determine protected input availability.</p>
      : !platform.data.question_submission_available ? <section className="card">
        <h2>Protected question submission is disabled</h2>
        <p>Requires explicit development activation, an external wrapping key and a restricted writer role.
          Analytics and model dispatch remain disabled.</p>
      </section> : <SignedInQuestions />}
  </div>;
}
