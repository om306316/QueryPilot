import { useEffect, useId, useRef, useState } from "react";
import { registerSource, rotateSource, sourceMessage, type SourceMetadata } from "../services/sources";
import { Button } from "./ui/button";

export function SourceCredentialForm({ source, onSaved, onCancel }: { source?: SourceMetadata; onSaved: () => void; onCancel?: () => void }) {
  const id = useId();
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [port, setPort] = useState("5432");
  const [database, setDatabase] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => { pending.current?.abort(); }, []);

  async function submit() {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setError(null);
    const credentials = { username, password };
    setUsername("");
    setPassword("");
    try {
      // Secret-bearing request variables must not enter MutationCache or query keys.
      if (source) await rotateSource(source, credentials, controller.signal);
      else await registerSource({
        name, host, port: Number(port), database_name: database, credentials,
      }, controller.signal);
      if (!controller.signal.aborted) {
        setName(""); setHost(""); setDatabase("");
        onSaved();
      }
    } catch (failure) {
      if (!controller.signal.aborted) setError(`${sourceMessage(failure)} If the outcome is uncertain, refresh before entering credentials again; changes are not retried automatically.`);
    } finally {
      if (!controller.signal.aborted) setBusy(false);
      pending.current = null;
    }
  }

  return <form className="auth-form" onSubmit={(event) => { event.preventDefault(); void submit(); }}>
    <fieldset className="credentials" disabled={busy}>
      <legend>{source ? `Replace credentials for ${source.name}` : "Register a synthetic PostgreSQL source"}</legend>
      {!source && <>
        <label htmlFor={`${id}-name`}>Source name</label>
        <input id={`${id}-name`} required maxLength={80} value={name} onChange={(event) => { setName(event.target.value); }} />
        <label htmlFor={`${id}-host`}>Database hostname</label>
        <input id={`${id}-host`} required maxLength={253} value={host} autoComplete="off" onChange={(event) => { setHost(event.target.value); }} />
        <label htmlFor={`${id}-port`}>Database port</label>
        <input id={`${id}-port`} required type="number" min={1} max={65535} value={port} onChange={(event) => { setPort(event.target.value); }} />
        <label htmlFor={`${id}-database`}>Database name</label>
        <input id={`${id}-database`} required maxLength={63} value={database} autoComplete="off" onChange={(event) => { setDatabase(event.target.value); }} />
      </>}
      <label htmlFor={`${id}-username`}>Source username</label>
      <input id={`${id}-username`} required maxLength={63} value={username} autoComplete="off" onChange={(event) => { setUsername(event.target.value); }} />
      <label htmlFor={`${id}-password`}>Source password</label>
      <input id={`${id}-password`} required type="password" maxLength={4096} value={password} autoComplete="new-password" onChange={(event) => { setPassword(event.target.value); }} />
      <small>Credentials are encrypted, never returned, and cleared when submitted. No connection is opened.</small>
      <Button type="submit">{busy ? "Protecting credentials..." : source ? "Replace source credentials" : "Register unverified source"}</Button>
      {onCancel && <Button type="button" variant="outline" onClick={onCancel}>Cancel credential replacement</Button>}
    </fieldset>
    {error && <p role="alert">{error}</p>}
  </form>;
}
