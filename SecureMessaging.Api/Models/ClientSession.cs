using SecureMessaging.Core.Models;

namespace SecureMessaging.Api.Models;

public class ClientSession
{
    public AesKey AesKey { get; set; } = new();

    public DateTimeOffset ExpiresAt { get; set; }
}