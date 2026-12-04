import { zodResolver } from "@hookform/resolvers/zod";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useForm } from "react-hook-form";
import { Link } from "react-router";
import type { z } from "zod";
import {
  authMessage, fetchIdentity, loginSchema, refreshSession,
  registerAccount, registrationSchema, signIn, signOut, signOutEverywhere,
} from "../services/auth";
import type { Identity } from "../services/auth";
import { fetchPlatform } from "../services/platform";
import { Button } from "./ui/button";
import { PasswordChange } from "./PasswordChange";

function Credentials({ registering, onSuccess, onBusy }: {
  registering: boolean;
  onSuccess: (identity: Identity) => Promise<void>;
  onBusy: (busy: boolean) => void;
}) {
  return registering
    ? <Registration onSuccess={onSuccess} onBusy={onBusy} />
    : <Login onSuccess={onSuccess} onBusy={onBusy} />;
}

interface FormCallbacks {
  onSuccess: (identity: Identity) => Promise<void>;
  onBusy: (busy: boolean) => void;
}

function Login({ onSuccess, onBusy }: FormCallbacks) {
  const [failure, setFailure] = useState("");
  const { register, handleSubmit, formState: { errors, isSubmitting } } = useForm<z.infer<typeof loginSchema>>({
    resolver: zodResolver(loginSchema),
    defaultValues: { email: "", password: "", organization_id: "" },
  });
  return <form className="auth-form" noValidate onSubmit={handleSubmit(async (values) => {
    setFailure(""); onBusy(true);
    try { await onSuccess(await signIn(values)); }
    catch (error) { setFailure(authMessage(error)); }
    finally { onBusy(false); }
  })}>
    <label htmlFor="login-email">Email</label>
    <input id="login-email" type="email" autoComplete="username" {...register("email")} aria-invalid={!!errors.email} />
    {errors.email && <span className="field-error" role="alert">{errors.email.message}</span>}
    <label htmlFor="login-password">Password</label>
    <input id="login-password" type="password" autoComplete="current-password" {...register("password")} aria-invalid={!!errors.password} />
    {errors.password && <span className="field-error" role="alert">{errors.password.message}</span>}
    <label htmlFor="login-organization">Organization UUID</label>
    <input id="login-organization" autoComplete="off" {...register("organization_id")} aria-invalid={!!errors.organization_id} />
    <small>Use the organization ID returned when your development account was created.</small>
    {errors.organization_id && <span className="field-error" role="alert">{errors.organization_id.message}</span>}
    {failure && <p className="field-error" role="alert">{failure}</p>}
    <Button type="submit" disabled={isSubmitting}>{isSubmitting ? "Signing in..." : "Sign in"}</Button>
  </form>;
}

function Registration({ onSuccess, onBusy }: FormCallbacks) {
  const [failure, setFailure] = useState("");
  const { register, handleSubmit, formState: { errors, isSubmitting } } = useForm<z.infer<typeof registrationSchema>>({
    resolver: zodResolver(registrationSchema),
    defaultValues: { email: "", password: "", organization_name: "" },
  });
  return <form className="auth-form" noValidate onSubmit={handleSubmit(async (values) => {
    setFailure(""); onBusy(true);
    try { await onSuccess(await registerAccount(values)); }
    catch (error) { setFailure(authMessage(error)); }
    finally { onBusy(false); }
  })}>
    <label htmlFor="registration-email">Email</label>
    <input id="registration-email" type="email" autoComplete="username" {...register("email")} aria-invalid={!!errors.email} />
    {errors.email && <span className="field-error" role="alert">{errors.email.message}</span>}
    <label htmlFor="registration-password">Password</label>
    <input id="registration-password" type="password" autoComplete="new-password" {...register("password")} aria-invalid={!!errors.password} />
    <small>Use 15-128 characters. Whitespace is preserved.</small>
    {errors.password && <span className="field-error" role="alert">{errors.password.message}</span>}
    <label htmlFor="registration-organization">Organization name</label>
    <input id="registration-organization" autoComplete="organization" {...register("organization_name")} aria-invalid={!!errors.organization_name} />
    {errors.organization_name && <span className="field-error" role="alert">{errors.organization_name.message}</span>}
    {failure && <p className="field-error" role="alert">{failure}</p>}
    <Button type="submit" disabled={isSubmitting}>{isSubmitting ? "Creating account..." : "Create development account"}</Button>
  </form>;
}

function Session() {
  const queryClient = useQueryClient();
  const session = useQuery({ queryKey: ["identity"], queryFn: ({ signal }) => fetchIdentity(signal), retry: false });
  const [registering, setRegistering] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState("");
  const replaceIdentity = async (identity: Identity | null) => {
    await Promise.all([
      queryClient.cancelQueries({ queryKey: ["identity"] }),
      queryClient.cancelQueries({ queryKey: ["tenant"] }),
    ]);
    queryClient.removeQueries({ queryKey: ["tenant"] });
    queryClient.setQueryData(["identity"], identity);
  };
  const signedIn = async (identity: Identity) => {
    await replaceIdentity(identity);
    setFailure("");
    setRegistering(false);
  };
  const refresh = async () => {
    setBusy(true); setFailure("");
    try { await signedIn(await refreshSession()); }
    catch (error) {
      await replaceIdentity(null);
      setFailure(authMessage(error));
    } finally { setBusy(false); }
  };
  const logout = async (everywhere = false) => {
    setBusy(true); setFailure("");
    try {
      if (everywhere) await signOutEverywhere();
      else await signOut();
      await replaceIdentity(null);
    }
    catch (error) { setFailure(authMessage(error)); }
    finally { setBusy(false); }
  };
  if (session.isPending) return <p role="status">Checking your current session...</p>;
  if (session.isError) return <div role="alert">
    <p>{authMessage(session.error)}</p>
    <Button variant="outline" onClick={() => { void session.refetch(); }}>Retry session check</Button>
  </div>;
  return <>
    {failure && <p className="field-error" role="alert">{failure}</p>}
    {session.data ? <div className="session-details">
      <h2>Signed in to {session.data.organization_name}</h2>
      <dl>
        <dt>Role</dt><dd>{session.data.role}</dd>
        <dt>Organization UUID</dt><dd><code>{session.data.organization_id}</code></dd>
        <dt>User UUID</dt><dd><code>{session.data.user_id}</code></dd>
      </dl>
      <Link to="/organization">View organization and administration</Link>
      <div className="auth-actions">
        <Button variant="outline" disabled={busy} onClick={() => { void refresh(); }}>Renew session</Button>
        <Button disabled={busy} onClick={() => { void logout(); }}>Sign out</Button>
        <Button variant="outline" disabled={busy} onClick={() => { void logout(true); }}>Sign out all devices</Button>
      </div>
      <p>Signing out all devices also invalidates your API keys in every organization.</p>
      <PasswordChange disabled={busy} onBusy={setBusy} onSignedOut={() => replaceIdentity(null)} />
    </div> : <>
      <h2>{registering ? "Create a synthetic development workspace" : "Sign in to your workspace"}</h2>
      <fieldset className="credentials" disabled={busy}>
        <Credentials registering={registering} onSuccess={signedIn} onBusy={setBusy} />
      </fieldset>
      <div className="auth-actions">
        <Button variant="outline" disabled={busy} onClick={() => { setFailure(""); setRegistering(!registering); }}>
          {registering ? "Use an existing account" : "Create a development account"}
        </Button>
        <Button variant="outline" disabled={busy} onClick={() => { void refresh(); }}>Restore existing session</Button>
      </div>
    </>}
  </>;
}

export function Account() {
  const platform = useQuery({ queryKey: ["platform"], queryFn: ({ signal }) => fetchPlatform(signal), retry: false });
  return <>
    <header className="page-heading"><div><p className="eyebrow">ACCOUNT & WORKSPACE</p><h1>Your identity. Your organization.</h1></div></header>
    <section className="card account-card">
      <span className="badge">Development-only authentication</span>
      <p>Use synthetic accounts on private development ports. Verification, recovery and production onboarding are not available.</p>
      {platform.isPending ? <p role="status">Checking authentication availability...</p>
        : platform.isError ? <div role="alert"><p>Cannot determine whether authentication is available.</p>
          <Button variant="outline" onClick={() => { void platform.refetch(); }}>Retry availability check</Button></div>
        : !platform.data.authentication_available ? <div role="status"><h2>Authentication is disabled</h2>
          <p>Provision a restricted API database role and enable local authentication with an exact application origin. See docs/deployment/local-auth.md.</p></div>
        : <Session />}
    </section>
  </>;
}
