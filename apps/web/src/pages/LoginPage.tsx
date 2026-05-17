import { FormEvent, useMemo, useState } from "react";
import { useNavigate } from "react-router-dom";
import { LOGIN_ASSERTION_TYPE, PROTOCOL_VERSION } from "@aca/shared";
import { api } from "../lib/api";
import { getClientContext, suggestDeviceName } from "../lib/deviceContext";
import { keyProvider } from "../lib/keyProvider";
import { useAuthStore } from "../store/authStore";

type LoginStartResponse = {
  pending_login_id: string;
  challenge: string;
  allowed_devices: Array<{ id: string; name: string; trusted: boolean }>;
  server_context: { origin_expected: string; timestamp: number; nonce: string; risk_hints: string[] };
  message: string;
};

export function LoginPage() {
  const navigate = useNavigate();
  const setAuth = useAuthStore((s) => s.setAuth);
  const [email, setEmail] = useState("");
  const [pin, setPin] = useState("");
  const [status, setStatus] = useState<string | null>(null);
  const [contextInfo, setContextInfo] = useState<LoginStartResponse | null>(null);
  const [deviceName] = useState(suggestDeviceName());

  const knownLocalDevices = useMemo(() => keyProvider.listDevices(), []);

  const login = async (event: FormEvent) => {
    event.preventDefault();
    setStatus(null);
    const mappedDevice = keyProvider.getEmailDevice(email);
    const localDevices = keyProvider.listDevices();
    const candidates = mappedDevice
      ? [mappedDevice, ...localDevices.filter((id) => id !== mappedDevice)]
      : [...localDevices];

    if (candidates.length === 0) {
      setStatus("No local private key found in this browser. Use recovery flow.");
      return;
    }

    let lastError = "No matching local private key for this account. Use recovery flow from trusted device.";

    for (const deviceId of candidates) {
      const start = await api.request<LoginStartResponse>("/auth/login/start", {
        method: "POST",
        body: JSON.stringify({
          email,
          origin: window.location.origin,
          client_context: getClientContext()
        })
      });
      setContextInfo(start);

      const assertionPayload = {
        type: LOGIN_ASSERTION_TYPE,
        version: PROTOCOL_VERSION,
        pending_login_id: start.pending_login_id,
        challenge: start.challenge,
        email,
        device_id: deviceId,
        origin: window.location.origin,
        timestamp: Date.now(),
        client_context: getClientContext()
      };

      let signature: string;
      try {
        signature = await keyProvider.signPayload(deviceId, pin, assertionPayload);
      } catch (error) {
        if (error instanceof Error && error.message.includes("Invalid local PIN")) {
          setStatus("Invalid local PIN.");
          return;
        }
        continue;
      }

      try {
        const finish = await api.request<{ status: "SUCCESS" | "STEP_UP_REQUIRED"; reasons?: string[]; risk_score?: number }>(
          "/auth/login/finish",
          {
            method: "POST",
            body: JSON.stringify({
              pending_login_id: start.pending_login_id,
              device_id: deviceId,
              assertion_payload: assertionPayload,
              signature
            })
          }
        );

        keyProvider.linkEmailToDevice(email, deviceId);

        if (finish.status === "STEP_UP_REQUIRED") {
          sessionStorage.setItem(
            "aca_step_up",
            JSON.stringify({
              pending_login_id: start.pending_login_id,
              reasons: finish.reasons ?? [],
              risk_score: finish.risk_score
            })
          );
          navigate("/step-up");
          return;
        }

        const me = await api.request<{ user: any; session: any }>("/me");
        setAuth(me.user, me.session);
        navigate("/dashboard");
        return;
      } catch (error) {
        lastError = error instanceof Error ? error.message : "Login failed.";
      }
    }

    setStatus(lastError);
  };

  return (
    <div className="card">
      <h2>Login with device key (no password, no OTP)</h2>
      <p className="muted">Known local devices in this browser: {knownLocalDevices.length}</p>
      <form className="grid" onSubmit={login}>
        <input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" required />
        <input value={pin} onChange={(e) => setPin(e.target.value)} placeholder="Local PIN" type="password" required />
        <button type="submit">Start login and sign challenge</button>
      </form>

      {contextInfo ? (
        <div className="card">
          <h3>Authentication context</h3>
          <ul>
            <li>Origin: {window.location.origin}</li>
            <li>Browser/OS: {navigator.userAgent}</li>
            <li>Platform: {navigator.platform}</li>
            <li>Device name hint: {deviceName}</li>
            <li>Time: {new Date(contextInfo.server_context.timestamp).toLocaleString()}</li>
          </ul>
        </div>
      ) : null}

      {status ? <p>{status}</p> : null}
    </div>
  );
}
