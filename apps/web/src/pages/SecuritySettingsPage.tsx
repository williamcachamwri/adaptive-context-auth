import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../lib/api";
import { useAuthStore } from "../store/authStore";

export function SecuritySettingsPage() {
  const session = useAuthStore((s) => s.session);
  const clearAuth = useAuthStore((s) => s.clear);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [status, setStatus] = useState<string | null>(null);
  const navigate = useNavigate();

  const withProof = async <T,>(path: string, body: Record<string, unknown>) => {
    if (!session) throw new Error("No active session");
    const pin = window.prompt("Enter local PIN to approve this action") ?? "";
    return api.signedRequest<T>({
      sessionId: session.id,
      deviceId: session.deviceId,
      pin,
      method: "POST",
      path,
      body
    });
  };

  const regenerate = async () => {
    setStatus(null);
    const result = await withProof<{ recovery_codes: string[] }>("/recovery-codes/regenerate", {});
    setCodes(result.recovery_codes);
  };

  const logoutAll = async () => {
    await withProof("/auth/logout-all", {});
    clearAuth();
    navigate("/login");
  };

  return (
    <div className="card">
      <h2>Security Settings</h2>
      <p className="muted">Recovery codes are one-time and shown once per regeneration.</p>
      <div className="row">
        <button onClick={regenerate}>Regenerate recovery codes</button>
        <button className="danger" onClick={logoutAll}>
          Logout all sessions
        </button>
      </div>
      {status ? <p>{status}</p> : null}
      {codes ? <pre className="codes">{codes.join("\n")}</pre> : null}
    </div>
  );
}
