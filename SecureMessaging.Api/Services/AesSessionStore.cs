
using System.Collections.Concurrent;
using SecureMessaging.Api.Models;
using SecureMessaging.Core.Models;

namespace SecureMessaging.Api.Services;

public class AesSessionStore
{
    private readonly ConcurrentDictionary<string, ClientSession> _sessions = new();

    public bool Add(string sessionId, AesKey aesKey, DateTimeOffset expiresAt)
    {
        var session = new ClientSession
        {
            AesKey = aesKey,
            ExpiresAt = expiresAt
        };

        return _sessions.TryAdd(sessionId, session);
    }

    public ClientSession? GetSession(string sessionId)
    {
        return _sessions.TryGetValue(sessionId, out var session) ? session : null;
    }

    public IEnumerable<KeyValuePair<string, ClientSession>> GetAll()
    {
        return _sessions.ToArray();
    }
}
