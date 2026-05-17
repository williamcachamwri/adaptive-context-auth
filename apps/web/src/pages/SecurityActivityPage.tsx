import { useEffect, useState } from "react";
import { api } from "../lib/api";

type EventItem = {
  id: string;
  eventType: string;
  result: string;
  riskScore?: number;
  ip?: string;
  createdAt: string;
};

export function SecurityActivityPage() {
  const [events, setEvents] = useState<EventItem[]>([]);
  const [eventType, setEventType] = useState("");

  const load = () => {
    const query = eventType ? `?event_type=${encodeURIComponent(eventType)}` : "";
    api.request<{ events: EventItem[] }>(`/audit-events${query}`).then((result) => setEvents(result.events));
  };

  useEffect(load, []);

  return (
    <div className="card">
      <h2>Security Activity</h2>
      <div className="row">
        <input value={eventType} onChange={(e) => setEventType(e.target.value)} placeholder="Filter by event type" />
        <button onClick={load}>Apply filter</button>
      </div>
      <ul>
        {events.map((event) => (
          <li key={event.id}>
            {new Date(event.createdAt).toLocaleString()} - {event.eventType} - {event.result} - risk {event.riskScore ?? "-"} - ip {event.ip ?? "-"}
          </li>
        ))}
      </ul>
    </div>
  );
}
