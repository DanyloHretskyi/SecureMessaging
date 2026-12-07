
import { useState } from 'react';
import type { HttpLogEntry } from '../services/apiService';

interface HttpLogProps {
  entries: HttpLogEntry[];
}

export default function HttpLog({ entries }: HttpLogProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);

  return (
    <section className="panel">
      <div className="section-heading">
        <h2>HTTP Exchange</h2>
        <span>{entries.length} requests</span>
      </div>

      {entries.length === 0 ? (
        <p className="muted">No requests yet.</p>
      ) : (
        <div className="http-list">
          {entries.map((entry) => (
            <div className="http-entry" key={entry.id}>
              <button
                className="http-entry-button"
                onClick={() =>
                  setExpandedId(
                    expandedId === entry.id ? null : entry.id
                  )
                }
              >
                <span className="method">{entry.method}</span>
                <span className="http-url">
                  {new URL(entry.url).pathname}
                </span>
                <span className={
                  entry.status !== null &&
                  entry.status >= 200 &&
                  entry.status < 300
                    ? 'status-success'
                    : 'status-error'
                }>
                  {entry.status ?? 'Error'}
                </span>
                <span>{entry.durationMs} ms</span>
              </button>

              {expandedId === entry.id && (
                <div className="http-details">
                  <h3>Request</h3>
                  <pre>{JSON.stringify({
                    method: entry.method,
                    url: entry.url,
                    headers: entry.requestHeaders,
                    body: entry.requestBody,
                  }, null, 2)}</pre>

                  <h3>Response</h3>
                  <pre>{JSON.stringify({
                    status: entry.status,
                    durationMs: entry.durationMs,
                    headers: entry.responseHeaders,
                    body: entry.responseBody,
                    error: entry.error,
                  }, null, 2)}</pre>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
