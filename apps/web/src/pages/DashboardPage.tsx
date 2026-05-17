import { useEffect, useState } from "react";
import { api } from "../lib/api";
import { useAuthStore } from "../store/authStore";

export function DashboardPage() {
  const [summary, setSummary] = useState<any>(null);
  const user = useAuthStore((s) => s.user);
  const session = useAuthStore((s) => s.session);

  useEffect(() => {
    api.request("/me/security-summary").then(setSummary).catch(() => undefined);
  }, []);

  return (
    <div className="grid two">
      <section className="card">
        <h2>User</h2>
        <p>Email: {user?.email}</p>
        <p>Display name: {user?.displayName}</p>
        <p>Current device: {session?.deviceId}</p>
        <p>Session expires: {session?.expiresAt ? new Date(session.expiresAt).toLocaleString() : "-"}</p>
      </section>
      <section className="card">
        <h2>Security Summary</h2>
        <p>Last login risk score: {summary?.latest_login_risk_score ?? "N/A"}</p>
        <ul>
          {(summary?.recommendations ?? []).map((item: string) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </section>
      <section className="card">
        <h2>Important limitations</h2>
        <ul>
          <li>This is a demo architecture and not security-absolute.</li>
          <li>Private keys in browser storage are weaker than hardware-backed passkeys.</li>
          <li>Malware on user device remains a serious risk.</li>
          <li>Poor recovery design can become a security weakness.</li>
        </ul>
      </section>
    </div>
  );
}
