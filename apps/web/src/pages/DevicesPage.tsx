import { FormEvent, useEffect, useState } from "react";
import { api } from "../lib/api";
import { keyProvider } from "../lib/keyProvider";
import { useAuthStore } from "../store/authStore";

type Device = {
  id: string;
  name: string;
  trusted: boolean;
  revoked: boolean;
  createdAt: string;
  lastUsedAt?: string;
  lastIp?: string;
  lastUserAgent?: string;
};

export function DevicesPage() {
  const session = useAuthStore((s) => s.session);
  const [devices, setDevices] = useState<Device[]>([]);
  const [newDeviceName, setNewDeviceName] = useState("Backup browser");
  const [newDevicePin, setNewDevicePin] = useState("");
  const [status, setStatus] = useState<string | null>(null);

  const load = () => {
    api.request<{ devices: Device[] }>("/devices").then((r) => setDevices(r.devices));
  };

  useEffect(load, []);

  const withProof = async <T,>(method: "POST" | "PATCH", path: string, body: Record<string, unknown>): Promise<T> => {
    if (!session) throw new Error("No session");
    const pin = window.prompt("Enter local PIN to approve this sensitive action") ?? "";
    return api.signedRequest<T>({ sessionId: session.id, deviceId: session.deviceId, pin, method, path, body });
  };

  const revoke = async (id: string) => {
    await withProof("POST", `/devices/${id}/revoke`, {});
    load();
  };

  const toggleTrust = async (device: Device) => {
    await withProof("POST", `/devices/${device.id}/${device.trusted ? "untrust" : "trust"}`, {});
    load();
  };

  const rename = async (device: Device) => {
    const name = window.prompt("New device name", device.name);
    if (!name) return;
    await withProof("PATCH", `/devices/${device.id}`, { name });
    load();
  };

  const addDevice = async (event: FormEvent) => {
    event.preventDefault();
    setStatus(null);
    if (!session) return;
    const newDeviceId = crypto.randomUUID();
    const { publicJwk } = await keyProvider.createDeviceKey(newDeviceId, newDevicePin);
    await withProof("POST", "/devices/register", {
      device_id: newDeviceId,
      device_name: newDeviceName,
      public_key: publicJwk,
      public_key_alg: "ECDSA_P256_SHA256"
    });
    setStatus("Backup device registered.");
    load();
  };

  return (
    <div className="card">
      <h2>Devices</h2>
      <p className="muted">Revoked devices can no longer login. Sensitive actions require signed session proof.</p>
      <table>
        <thead>
          <tr>
            <th>Name</th>
            <th>Device ID</th>
            <th>Trusted</th>
            <th>Status</th>
            <th>Last IP</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {devices.map((device) => (
            <tr key={device.id}>
              <td>{device.name}</td>
              <td>{device.id.slice(0, 10)}...</td>
              <td>{device.trusted ? "Yes" : "No"}</td>
              <td>{device.revoked ? "Revoked" : "Active"}</td>
              <td>{device.lastIp ?? "-"}</td>
              <td>
                <div className="row">
                  <button className="secondary" onClick={() => rename(device)}>
                    Rename
                  </button>
                  <button className="secondary" onClick={() => toggleTrust(device)}>
                    {device.trusted ? "Untrust" : "Trust"}
                  </button>
                  <button className="danger" onClick={() => revoke(device.id)}>
                    Revoke
                  </button>
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <div className="card">
        <h3>Add new device</h3>
        <form className="grid" onSubmit={addDevice}>
          <input value={newDeviceName} onChange={(e) => setNewDeviceName(e.target.value)} placeholder="Device name" required />
          <input value={newDevicePin} onChange={(e) => setNewDevicePin(e.target.value)} type="password" placeholder="Local PIN for new device" required />
          <button type="submit">Generate key and register device</button>
        </form>
        {status ? <p>{status}</p> : null}
      </div>
    </div>
  );
}
