import { FormEvent, useMemo, useState } from "react";
import { api } from "../lib/api";
import { getClientContext, suggestDeviceName } from "../lib/deviceContext";
import { keyProvider } from "../lib/keyProvider";

export function RegisterPage() {
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [deviceName, setDeviceName] = useState(suggestDeviceName());
  const [pin, setPin] = useState("");
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const supportsWebAuthn = useMemo(() => typeof window.PublicKeyCredential !== "undefined", []);

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    setMessage(null);
    const deviceId = crypto.randomUUID();
    const { publicJwk } = await keyProvider.createDeviceKey(deviceId, pin);

    const result = await api.request<{ recoveryCodes: string[] }>("/auth/register", {
      method: "POST",
      body: JSON.stringify({
        email,
        display_name: displayName,
        device_id: deviceId,
        device_name: deviceName,
        public_key: publicJwk,
        public_key_alg: "ECDSA_P256_SHA256",
        origin: window.location.origin,
        client_context: getClientContext()
      })
    });

    keyProvider.linkEmailToDevice(email, deviceId);
    setRecoveryCodes(result.recoveryCodes);
    setMessage("Registration complete. Recovery codes are shown once only.");
  };

  return (
    <div className="card">
      <h2>Register without password or OTP</h2>
      <p className="muted">
        This device stores a private key locally. The server stores only the public key. This is a demo architecture,
        not a production-hardened implementation.
      </p>
      {supportsWebAuthn ? (
        <small>Browser supports WebAuthn. Demo currently uses local PIN abstraction to emulate local user consent.</small>
      ) : (
        <small>WebAuthn unavailable in this browser; using local PIN demo signer.</small>
      )}
      <form className="grid" onSubmit={onSubmit}>
        <input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="Email" required />
        <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="Display name" required />
        <input value={deviceName} onChange={(e) => setDeviceName(e.target.value)} placeholder="Device name" required />
        <input
          value={pin}
          onChange={(e) => setPin(e.target.value)}
          placeholder="Local PIN used before signing"
          required
          type="password"
        />
        <button type="submit">Create account + device key</button>
      </form>
      {message ? <p>{message}</p> : null}
      {recoveryCodes ? (
        <div className="card">
          <h3>Recovery codes (show once)</h3>
          <pre className="codes">{recoveryCodes.join("\n")}</pre>
          <p className="muted">Save these securely. If device is lost, recovery code can be used for step-up.</p>
          <button onClick={() => setRecoveryCodes(null)}>I have saved my recovery codes</button>
        </div>
      ) : null}
    </div>
  );
}
