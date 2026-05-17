import { FormEvent, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { useAuthStore } from "../store/authStore";

export function StepUpPage() {
  const navigate = useNavigate();
  const setAuth = useAuthStore((s) => s.setAuth);
  const [code, setCode] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const payload = useMemo(() => {
    const raw = sessionStorage.getItem("aca_step_up");
    return raw ? (JSON.parse(raw) as { pending_login_id: string; reasons: string[]; risk_score?: number }) : null;
  }, []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!payload) return;
    await api.request("/auth/step-up/recovery-code", {
      method: "POST",
      body: JSON.stringify({ pending_login_id: payload.pending_login_id, recovery_code: code })
    });
    const me = await api.request<{ user: any; session: any }>("/me");
    setAuth(me.user, me.session);
    sessionStorage.removeItem("aca_step_up");
    navigate("/dashboard");
  };

  return (
    <div className="card">
      <h2>Step-up required</h2>
      <p className="muted">
        Risk-based authentication requested extra verification. This can happen on new IP/device context, high risk score,
        or after recent recovery usage.
      </p>
      {payload ? (
        <div>
          <p>Risk score: {payload.risk_score ?? "N/A"}</p>
          <p>Reasons: {(payload.reasons ?? []).join(", ") || "Context change detected"}</p>
        </div>
      ) : (
        <p>No pending step-up login found.</p>
      )}
      <form className="grid" onSubmit={submit}>
        <input value={code} onChange={(e) => setCode(e.target.value)} placeholder="Recovery code (ABCD-EFGH-IJKL)" required />
        <button type="submit">Verify recovery code</button>
      </form>
      {message ? <p>{message}</p> : null}
    </div>
  );
}
