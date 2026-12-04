import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { createKey, fetchKeys, keyMessage, keyScope, revokeKey, rotateKey, type IssuedKey } from "../services/apiKeys";
import { Button } from "./ui/button";

export function APIKeys({ userId, organizationId }: { userId: string; organizationId: string }) {
  const client = useQueryClient();
  const queryKey = ["tenant", userId, organizationId, "api-keys"];
  const inventory = useQuery({ queryKey, queryFn: ({ signal }) => fetchKeys(signal), retry: false });
  const [name, setName] = useState("");
  const [scope, setScope] = useState<"organization.read" | "members.read" | "audit.read">("organization.read");
  const [secret, setSecret] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const pending = useRef<AbortController | null>(null);
  useEffect(() => () => { pending.current?.abort(); }, []);

  async function change(operation: (signal: AbortSignal) => Promise<IssuedKey | void>) {
    if (pending.current) return;
    const controller = new AbortController();
    pending.current = controller;
    setBusy(true);
    setSecret(null);
    setNotice(null);
    setError(null);
    try {
      // Secret-bearing responses deliberately bypass both QueryCache and MutationCache.
      const result = await operation(controller.signal);
      if (controller.signal.aborted) return;
      setSecret(result ? result.secret : null);
      setNotice(result ? "New secret issued. Store it safely before dismissing." : "Key revoked.");
      await Promise.all([
        client.invalidateQueries({ queryKey }),
        client.invalidateQueries({ queryKey: ["tenant", userId, organizationId, "audit"] }),
      ]);
    } catch (failure) {
      if (!controller.signal.aborted) setError(`${keyMessage(failure)} If the outcome is uncertain, refresh before retrying; a lost secret cannot be retrieved.`);
    } finally {
      if (!controller.signal.aborted) setBusy(false);
      pending.current = null;
    }
  }

  return <section className="card">
    <div className="section-heading"><h2>Organization API keys</h2>
      <Button variant="outline" disabled={busy || inventory.isFetching}
        onClick={() => { void inventory.refetch(); }}>Refresh keys</Button></div>
    <p>Read-only keys inherit the creator&apos;s current permissions. Only the original creator can rotate.
      Disabling membership revokes its keys. All-device sign-out or password replacement invalidates your keys everywhere.</p>
    <form onSubmit={(event) => {
      event.preventDefault();
      void change((signal) => createKey({ name: name.trim(), scopes: [scope], lifetime_days: 30 }, signal));
    }}>
      <fieldset disabled={busy}><legend>Issue a 30-day read key</legend>
        <label>Key name<input required maxLength={80} value={name}
          onChange={(event) => { setName(event.target.value); }} /></label>
        <label>Key scope<select value={scope} onChange={(event) => {
          setScope(keyScope.parse(event.target.value));
        }}><option value="organization.read">Organization details</option>
          <option value="members.read">Member preview</option>
          <option value="audit.read">Audit preview</option></select></label>
        <Button type="submit" disabled={!name.trim()}>Create read-only key</Button>
      </fieldset>
    </form>
    {notice && <p role="status">{notice}</p>}
    {secret && <div>
      <p>This secret is shown once. Save it in an approved secret manager, not browser storage or logs.</p>
      <label>New API key secret<textarea readOnly autoComplete="off" spellCheck={false} value={secret} /></label>
      <Button variant="outline" onClick={() => { setSecret(null); setNotice(null); }}>Dismiss secret</Button>
    </div>}
    {error && <p role="alert">{error}</p>}
    {inventory.isPending ? <p role="status">Loading API keys...</p>
      : inventory.isError ? <p role="alert">{keyMessage(inventory.error)}</p>
      : <><p>Unrevoked, unexpired credentials only. Inclusion does not guarantee validity after creator access changes.</p>
        {inventory.data.length === 0 ? <p>No unrevoked, unexpired keys.</p>
          : <div className="table-scroll"><table><caption>Issued organization key metadata, never stored secrets</caption>
            <thead><tr><th>Name</th><th>Prefix</th><th>Issued scopes</th><th>Expires (UTC)</th><th>Controls</th></tr></thead>
            <tbody>{inventory.data.map((key) => <tr key={key.id}>
              <td>{key.name}</td><td><code>{key.prefix}</code></td><td>{key.scopes.join(", ")}</td>
              <td>{new Date(key.expires_at).toLocaleString(undefined, { timeZone: "UTC" })}</td>
              <td><Button variant="outline" disabled={busy} onClick={() => {
                void change((signal) => rotateKey(key, signal));
              }}>Rotate {key.name}</Button>
                <Button variant="outline" disabled={busy} onClick={() => {
                  void change((signal) => revokeKey(key.id, signal));
                }}>Revoke {key.name}</Button></td>
            </tr>)}</tbody></table></div>}</>}
  </section>;
}
