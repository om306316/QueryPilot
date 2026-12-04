import { zodResolver } from "@hookform/resolvers/zod";
import { useState } from "react";
import { useForm } from "react-hook-form";
import type { z } from "zod";
import { AuthApiError, authMessage, changePassword, passwordChangeSchema } from "../services/auth";
import { Button } from "./ui/button";

export function PasswordChange({ disabled, onBusy, onSignedOut }: {
  disabled: boolean; onBusy: (busy: boolean) => void; onSignedOut: () => Promise<void>;
}) {
  const [failure, setFailure] = useState("");
  const { register, handleSubmit, reset, formState: { errors, isSubmitting } } = useForm<z.infer<typeof passwordChangeSchema>>({
    resolver: zodResolver(passwordChangeSchema),
    defaultValues: { current_password: "", new_password: "" },
  });
  return <section>
    <h3>Change your password</h3>
    <p>Requires your current password, signs out all devices and invalidates your API keys in every organization. Sign in again with the replacement password.</p>
    <form className="auth-form" noValidate onSubmit={handleSubmit(async (values) => {
      setFailure(""); onBusy(true);
      try {
        await changePassword(values);
        reset();
        await onSignedOut();
      } catch (error) {
        setFailure(error instanceof AuthApiError && error.status === 401
          ? "Current password was rejected or your session is no longer valid."
          : authMessage(error));
      } finally { onBusy(false); }
    })}>
      <fieldset className="credentials" disabled={disabled || isSubmitting}>
        <label htmlFor="current-password">Current password</label>
        <input id="current-password" type="password" autoComplete="current-password" {...register("current_password")} aria-invalid={!!errors.current_password} />
        {errors.current_password && <span role="alert">{errors.current_password.message}</span>}
        <label htmlFor="new-password">New password</label>
        <input id="new-password" type="password" autoComplete="new-password" {...register("new_password")} aria-invalid={!!errors.new_password} />
        {errors.new_password && <span role="alert">{errors.new_password.message}</span>}
        <Button type="submit">{isSubmitting ? "Changing password..." : "Change password and sign out"}</Button>
      </fieldset>
      {failure && <p role="alert">{failure} If the outcome is uncertain, check your session before retrying.</p>}
    </form>
  </section>;
}
