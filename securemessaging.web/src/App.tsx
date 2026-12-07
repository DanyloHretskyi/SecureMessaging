import { useCallback, useEffect, useState } from 'react';
import { keycloak, keycloakReady } from './keycloak';
import {
  clearCryptoSession,
  getSessions,
  sendEncryptedMessage,
  type HttpLogEntry,
  type SessionInfo,
} from './services/apiService';
import HttpLog from './components/HttpLog';
import './App.css';

interface ChatMessage {
  id: string;
  original: string;
  response: string;
}

function App() {
  const [authenticated, setAuthenticated] = useState(false);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const [message, setMessage] = useState('');
  const [messages, setMessages] = useState<ChatMessage[]>([]);
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [logs, setLogs] = useState<HttpLogEntry[]>([]);

  const addLog = useCallback((entry: HttpLogEntry) => {
    setLogs(previous => [...previous, entry]);
  }, []);

  const loadSessions = useCallback(async () => {
    const data = await getSessions(addLog);
    setSessions(data);
  }, [addLog]);

  useEffect(() => {
    let active = true;

    keycloakReady
      .then(async (isAuthenticated) => {
        if (!active) return;

        setAuthenticated(isAuthenticated);

        if (isAuthenticated) {
          try {
            await loadSessions();
          } catch (err) {
            if (active) {
              setError(
                err instanceof Error
                  ? err.message
                  : 'Failed to load sessions.'
              );
            }
          }
        }

        if (active) setLoading(false);
      })
      .catch(() => {
        if (active) {
          setError('Failed to connect to Keycloak.');
          setLoading(false);
        }
      });

    return () => {
      active = false;
    };
  }, [loadSessions]);

  const sendMessage = async () => {
    const text = message.trim();

    if (!text || busy) return;

    setBusy(true);
    setError('');

    try {
      const response = await sendEncryptedMessage(text, addLog);

      setMessages(previous => [
        ...previous,
        {
          id: crypto.randomUUID(),
          original: text,
          response,
        },
      ]);

      setMessage('');
      await loadSessions();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to send message.'
      );
    } finally {
      setBusy(false);
    }
  };

  const refreshSessions = async () => {
    setBusy(true);
    setError('');

    try {
      await loadSessions();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to load sessions.'
      );
    } finally {
      setBusy(false);
    }
  };

  const logout = () => {
    clearCryptoSession();

    void keycloak.logout({
      redirectUri: window.location.origin + '/',
    });
  };

  const username =
    keycloak.idTokenParsed?.name ??
    keycloak.idTokenParsed?.preferred_username ??
    'User';

  if (loading) {
    return (
      <main className="auth-container">
        <p>Connecting to Keycloak...</p>
      </main>
    );
  }

  if (!authenticated) {
    return (
      <main className="auth-container">
        <div className="panel auth-panel">
          <h1>SecureMessaging</h1>
          <p className="muted">
            Secure messaging with Keycloak authentication
          </p>

          {error && <p className="error-message">{error}</p>}

          <div className="auth-actions">
            <button onClick={() => void keycloak.login()}>
              Увійти
            </button>

            <button
              className="secondary-button"
              onClick={() => void keycloak.register()}
            >
              Зареєструватися
            </button>
          </div>
        </div>
      </main>
    );
  }

  return (
    <main className="app-container">
      <header className="app-header">
        <div>
          <h1>SecureMessaging</h1>
          <p className="muted">Welcome, {username}!</p>
        </div>

        <button className="secondary-button" onClick={logout}>
          Вийти
        </button>
      </header>

      {error && (
        <div className="error-message">
          {error}
        </div>
      )}

      <section className="panel">
        <h2>Encrypted Messages</h2>
        <p className="muted">
          Messages are encrypted using RSA and AES.
        </p>

        <div className="message-list">
          {messages.length === 0 ? (
            <p className="muted">No messages yet.</p>
          ) : (
            messages.map(item => (
              <div className="message-item" key={item.id}>
                <div className="user-message">
                  <strong>You</strong>
                  <p>{item.original}</p>
                </div>

                <div className="server-message">
                  <strong>Server</strong>
                  <p>{item.response}</p>
                </div>
              </div>
            ))
          )}
        </div>

        <form
          className="message-form"
          onSubmit={event => {
            event.preventDefault();
            void sendMessage();
          }}
        >
          <input
            value={message}
            onChange={event => setMessage(event.target.value)}
            placeholder="Enter your message..."
            disabled={busy}
          />

          <button
            type="submit"
            disabled={busy || !message.trim()}
          >
            {busy ? 'Sending...' : 'Send'}
          </button>
        </form>
      </section>

      <section className="panel">
        <div className="section-heading">
          <h2>Crypto Sessions</h2>

          <button
            className="secondary-button"
            disabled={busy}
            onClick={() => void refreshSessions()}
          >
            Refresh
          </button>
        </div>

        {sessions.length === 0 ? (
          <p className="muted">No sessions created yet.</p>
        ) : (
          <div className="session-list">
            {sessions.map(session => (
              <div className="session-item" key={session.sessionId}>
                <span className="session-id">
                  {session.sessionId}
                </span>

                <span className={
                  session.isValid
                    ? 'status-success'
                    : 'status-error'
                }>
                  {session.isValid ? 'Valid' : 'Expired'}
                </span>

                <span className="muted">
                  {new Date(session.expiresAt).toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      <HttpLog entries={logs} />
    </main>
  );
}

export default App;
