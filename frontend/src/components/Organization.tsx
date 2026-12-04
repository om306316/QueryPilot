import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router";
import { authMessage, fetchIdentity } from "../services/auth";
import { fetchAudit, fetchMembers, fetchOrganization, organizationMessage } from "../services/organization";
import { fetchPlatform } from "../services/platform";
import { Button } from "./ui/button";
import { MemberEditor } from "./MemberEditor";
import { APIKeys } from "./APIKeys";

function OrganizationContent() {
  const [saved, setSaved] = useState(false);
  const identity = useQuery({ queryKey: ["identity"], queryFn: ({ signal }) => fetchIdentity(signal), retry: false });
  const current = identity.data;
  const scope = ["tenant", current?.user_id, current?.organization_id];
  const organization = useQuery({
    queryKey: [...scope, "organization"], queryFn: ({ signal }) => fetchOrganization(signal),
    enabled: current != null, retry: false,
  });
  const members = useQuery({
    queryKey: [...scope, "members"], queryFn: ({ signal }) => fetchMembers(signal),
    enabled: current?.role === "ADMIN", retry: false,
  });
  const audit = useQuery({
    queryKey: [...scope, "audit"], queryFn: ({ signal }) => fetchAudit(signal),
    enabled: current?.role === "ADMIN", retry: false,
  });
  if (identity.isPending) return <p role="status">Checking your current session...</p>;
  if (identity.isError) return <div role="alert"><p>{authMessage(identity.error)}</p>
    <Button variant="outline" onClick={() => { void identity.refetch(); }}>Retry session check</Button></div>;
  if (!current) return <p>Sign in before viewing organization data. <Link to="/account">Open account</Link></p>;
  return <>
    <section className="card">
      {saved && <p role="status">Membership access saved.</p>}
      {organization.isPending ? <p role="status">Loading organization...</p>
        : organization.isError ? <div role="alert"><p>{organizationMessage(organization.error)}</p>
          <Button variant="outline" onClick={() => { void organization.refetch(); }}>Retry organization</Button></div>
        : <><p className="eyebrow">CURRENT ORGANIZATION</p><h2>{organization.data.name}</h2>
          <p>Organization UUID: <code>{organization.data.id}</code></p>
          <p>Your current role: {current.role}</p></>}
    </section>
    {current.role !== "ADMIN" ? <section className="card" role="status">
      <h2>Administrator access required</h2><p>Only current organization administrators can view member and audit previews.</p>
    </section> : <>
      <section className="card">
        <div className="section-heading"><h2>Member preview</h2>
          <Button variant="outline" disabled={members.isFetching} onClick={() => { void members.refetch(); }}>Refresh members</Button></div>
        {members.isPending ? <p role="status">Loading members...</p>
          : members.isError ? <p role="alert">{organizationMessage(members.error)}</p>
          : <><div className="table-scroll"><table><caption>Current organization members, bounded preview</caption>
            <thead><tr><th>User UUID</th><th>Role</th><th>State</th><th>Access controls</th></tr></thead>
            <tbody>{members.data.items.map((member) => <tr key={member.id}>
              <td><code>{member.user_id}</code></td><td>{member.role}</td><td>{member.enabled ? "Enabled" : "Disabled"}</td>
              <td><MemberEditor key={`${member.id}:${member.revision}`} member={member} onSaved={() => { setSaved(true); }} /></td>
            </tr>)}</tbody></table></div>
            {members.data.items.length === 0 && <p>No members were returned.</p>}
            <p>{members.data.has_more ? "More members exist beyond this preview." : "All current members fit in this preview."} Disabling access revokes this member&apos;s organization sessions and API keys. The last active administrator cannot be removed. Invitations are not enabled.</p></>}
      </section>
      <section className="card">
        <div className="section-heading"><h2>Recent audit activity</h2>
          <Button variant="outline" disabled={audit.isFetching} onClick={() => { void audit.refetch(); }}>Refresh audit</Button></div>
        {audit.isPending ? <p role="status">Loading audit...</p>
          : audit.isError ? <p role="alert">{organizationMessage(audit.error)}</p>
          : <><div className="table-scroll"><table><caption>Most recent organization audit events, bounded preview</caption>
            <thead><tr><th>When (UTC)</th><th>Action</th><th>Outcome</th><th>Actor membership UUID</th></tr></thead>
            <tbody>{audit.data.items.map((event) => <tr key={event.id}>
              <td>{new Date(event.created_at).toLocaleString(undefined, { timeZone: "UTC" })}</td>
              <td>{event.action}</td><td>{event.outcome}</td><td><code>{event.actor_membership_id}</code></td>
            </tr>)}</tbody></table></div>
            {audit.data.items.length === 0 && <p>No audit events were returned.</p>}
            {audit.data.has_more && <p>Older events exist beyond this preview. Full pagination is not yet available.</p>}</>}
      </section>
      <APIKeys key={`${current.user_id}:${current.organization_id}`} userId={current.user_id} organizationId={current.organization_id} />
    </>}
  </>;
}

export function Organization() {
  const platform = useQuery({ queryKey: ["platform"], queryFn: ({ signal }) => fetchPlatform(signal), retry: false });
  return <div className="organization-page">
    <header className="page-heading"><div><p className="eyebrow">ORGANIZATION / ADMINISTRATION</p><h1>Access with an accountable trail.</h1></div></header>
    {platform.isPending ? <p role="status">Checking availability...</p>
      : platform.isError ? <div role="alert"><p>Cannot determine organization availability.</p>
        <Button variant="outline" onClick={() => { void platform.refetch(); }}>Retry availability check</Button></div>
      : !platform.data.authentication_available ? <section className="card"><h2>Authentication is disabled</h2><Link to="/account">View development setup requirements</Link></section>
      : <OrganizationContent />}
  </div>;
}
