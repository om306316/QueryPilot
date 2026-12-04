import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import type { components } from "../services/api.generated";
import { organizationMessage, updateMember } from "../services/organization";
import { Button } from "./ui/button";

type Member = components["schemas"]["MemberData"];

export function MemberEditor({ member, onSaved }: { member: Member; onSaved: () => void }) {
  const [role, setRole] = useState(member.role);
  const [enabled, setEnabled] = useState(member.enabled);
  const client = useQueryClient();
  const change = useMutation({
    mutationFn: () => updateMember(member.id, { role, enabled, expected_revision: member.revision }),
    retry: false,
    onSuccess: async () => {
      await client.cancelQueries({ queryKey: ["tenant"] });
      await client.invalidateQueries({ queryKey: ["identity"] });
      await client.resetQueries({ queryKey: ["tenant"] });
      onSaved();
    },
  });
  return <form className="member-editor" onSubmit={(event) => { event.preventDefault(); change.mutate(); }}>
    <fieldset disabled={change.isPending}>
      <legend>Change access for {member.user_id}</legend>
      <label>Role<select value={role} onChange={(event) => {
        const value = event.target.value;
        if (value === "ADMIN" || value === "ANALYST" || value === "VIEWER") setRole(value);
      }}><option>ADMIN</option><option>ANALYST</option><option>VIEWER</option></select></label>
      <label><input type="checkbox" checked={enabled} onChange={(event) => { setEnabled(event.target.checked); }} />Enabled</label>
      <Button type="submit" disabled={role === member.role && enabled === member.enabled}>
        {change.isPending ? "Saving access..." : "Save access"}
      </Button>
    </fieldset>
    {change.isError && <p role="alert">{organizationMessage(change.error)} If the outcome is uncertain, refresh before retrying.</p>}
  </form>;
}
