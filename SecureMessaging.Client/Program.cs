
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using SecureMessaging.Core.Models;
using SecureMessaging.Core.Services;
using System.Security.Cryptography;

// Create an HTTP client to communicate with the API
using var httpClient = new HttpClient
{
    BaseAddress = new Uri("https://localhost:7130/")
};

// Use a separate HTTP client for Keycloak authentication.
using var keycloakClient = new HttpClient
{
    BaseAddress = new Uri("http://localhost:8080/")
};

const string clientId = "lab-console";
const string tokenEndpoint =
    "realms/oidc-lab/protocol/openid-connect/token";

// Keep the client secret outside the source code.
string clientSecret =
    Environment.GetEnvironmentVariable("LAB_CONSOLE_CLIENT_SECRET") ?? "";

if (string.IsNullOrWhiteSpace(clientSecret))
{
    Console.WriteLine("LAB_CONSOLE_CLIENT_SECRET is not configured.");
    return;
}

string? accessToken = null;
DateTimeOffset tokenExpiresAt = DateTimeOffset.MinValue;

// Create cryptographic services
IRsaService rsaService = new RsaService();
IAesService aesService = new AesService();

// Verify Keycloak authentication and API access.
await RunAuthTestsAsync();

// Establish the initial encrypted session
(AesKey aesKey, string sessionId) = await EstablishSessionAsync();

while (true)
{
    Console.Write("\nEnter message (or 'exit'): ");
    string? message = Console.ReadLine();

    if (message == "exit")
        break;

    if (string.IsNullOrWhiteSpace(message))
        continue;

    Console.WriteLine("\n========== CLIENT ==========");
    Console.WriteLine($"Original message: {message}");

    // Allow one retry if the current session has expired
    for (int attempt = 0; attempt < 2; attempt++)
    {
        // Calculate the SHA-256 hash of the original message
        byte[] messageBytes = Encoding.UTF8.GetBytes(message);
        byte[] hashBytes = SHA256.HashData(messageBytes);
        string messageHash = Convert.ToBase64String(hashBytes);

        // Encrypt the message with the current session's AES key
        string encryptedMessage = aesService.Encrypt(aesKey, message);

        Console.WriteLine($"Encrypted request: {encryptedMessage}");

        // Create a request containing the current session ID
        using var messageRequest = new HttpRequestMessage(
            HttpMethod.Post, "api/messages/send");

        messageRequest.Headers.Add("x-session-id", sessionId);
        messageRequest.Headers.Add("x-hash", messageHash);

        messageRequest.Content = JsonContent.Create(
            new EncryptedMessageRequest
            {
                CipherText = encryptedMessage
            });

        Console.WriteLine($"Message SHA-256: {messageHash}");

        // Ensure a valid Bearer token before sending the request.
        await EnsureAccessTokenAsync();

        // Send the encrypted message
        using var messageResponse = await httpClient.SendAsync(
            messageRequest);

        // Renew the session when the server returns HTTP 440
        if ((int)messageResponse.StatusCode == 440)
        {
            if (attempt == 0)
            {
                Console.WriteLine(
                    "Session expired (440). Creating a new session...");

                (aesKey, sessionId) = await EstablishSessionAsync();

                continue;
            }

            Console.WriteLine(
                "The renewed session has also expired. Message not sent.");

            break;
        }

        messageResponse.EnsureSuccessStatusCode();

        // Read the encrypted server response
        var result = await messageResponse.Content
            .ReadFromJsonAsync<EncryptedMessageResponse>();

        if (result is null)
        {
            Console.WriteLine("Invalid server response.");
            break;
        }

        Console.WriteLine("\n========== SERVER RESPONSE ==========");
        Console.WriteLine($"Encrypted response: {result.CipherText}");

        // Decrypt the response using the current AES key
        string decryptedResponse = aesService.Decrypt(
            aesKey, result.CipherText);

        Console.WriteLine($"Decrypted response: {decryptedResponse}");
        Console.WriteLine($"Session ID: {sessionId}");
        Console.WriteLine("=====================================");

        break;
    }
}

// Create a new RSA/AES session with the server
async Task<(AesKey aesKey, string sessionId)> EstablishSessionAsync()
{
    // Request the server to generate an RSA key pair
    await EnsureAccessTokenAsync();

    using var rsaResponse = await httpClient.PostAsync(
        "api/crypto-keys/generate/rsa-keys", null);

    rsaResponse.EnsureSuccessStatusCode();

    // Read the RSA key pair ID
    int rsaId = await rsaResponse.Content.ReadFromJsonAsync<int>();

    // Get the RSA public key
    await EnsureAccessTokenAsync();

    string publicKey = await httpClient.GetStringAsync(
        $"api/crypto-keys/rsa-public-key/{rsaId}");

    // Generate an AES key and IV
    AesKey newAesKey = aesService.GenerateSecretKey();

    // Generate a unique session ID
    string newSessionId = Guid.NewGuid().ToString();

    // Serialize the AES key and IV
    string sessionData = JsonSerializer.Serialize(newAesKey);

    // Encrypt the session data using the RSA public key
    string encryptedSessionData = rsaService.Encrypt(
        publicKey, sessionData);

    // Create a request to establish the session
    using var request = new HttpRequestMessage(
        HttpMethod.Post, "api/sessions/establish");

    request.Headers.Add("x-rsa-id", rsaId.ToString());
    request.Headers.Add("x-session-id", newSessionId);

    request.Content = JsonContent.Create(new CreateSessionRequest
    {
        EncryptedSessionData = encryptedSessionData
    });

    // Establish the new session
    await EnsureAccessTokenAsync();

    using var response = await httpClient.SendAsync(request);

    response.EnsureSuccessStatusCode();

    Console.WriteLine("Session established successfully!");
    Console.WriteLine($"RSA Key ID: {rsaId}");
    Console.WriteLine($"Session ID: {newSessionId}");

    return (newAesKey, newSessionId);
}

// Request an OAuth access token using Client Credentials.
async Task<HttpResponseMessage> RequestTokenAsync(string secret)
{
    using var request = new HttpRequestMessage(
        HttpMethod.Post, tokenEndpoint);

    // Authenticate to Keycloak using HTTP Basic.
    string credentials = Convert.ToBase64String(
        Encoding.UTF8.GetBytes($"{clientId}:{secret}"));

    request.Headers.Authorization =
        new AuthenticationHeaderValue("Basic", credentials);

    // OAuth token requests use form-encoded parameters.
    request.Content = new FormUrlEncodedContent(
        new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials"
        });

    return await keycloakClient.SendAsync(request);
}

// Reuse the access token until it needs renewal.
async Task EnsureAccessTokenAsync()
{
    if (accessToken is not null &&
        DateTimeOffset.UtcNow < tokenExpiresAt)
    {
        return;
    }

    using var response = await RequestTokenAsync(clientSecret);

    if (!response.IsSuccessStatusCode)
    {
        throw new HttpRequestException(
            $"Keycloak token request failed: HTTP {(int)response.StatusCode}");
    }

    string json = await response.Content.ReadAsStringAsync();
    using var document = JsonDocument.Parse(json);

    accessToken = document.RootElement
        .GetProperty("access_token")
        .GetString();

    if (string.IsNullOrWhiteSpace(accessToken))
    {
        throw new InvalidOperationException(
            "Keycloak did not return an access token.");
    }

    int expiresIn = document.RootElement
        .GetProperty("expires_in")
        .GetInt32();

    // Renew the token 30 seconds before expiration.
    tokenExpiresAt = DateTimeOffset.UtcNow.AddSeconds(
        Math.Max(1, expiresIn - 30));

    // Attach the Bearer token to subsequent API requests.
    httpClient.DefaultRequestHeaders.Authorization =
        new AuthenticationHeaderValue("Bearer", accessToken);

    Console.WriteLine(
        $"Access token obtained from Keycloak. Expires in {expiresIn} seconds.");
}

// Verify missing, invalid and valid authentication credentials.
async Task RunAuthTestsAsync()
{
    // Verify that the API rejects unauthenticated requests.
    using (var noTokenResponse = await httpClient.GetAsync("api/sessions"))
    {
        Console.WriteLine(
            $"GET /api/sessions without token: HTTP {(int)noTokenResponse.StatusCode}");
    }

    // Verify that Keycloak rejects invalid client credentials.
    using (var invalidResponse = await RequestTokenAsync(clientSecret + "-invalid"))
    {
        string body = await invalidResponse.Content.ReadAsStringAsync();

        using var document = JsonDocument.Parse(body);

        string errorName = document.RootElement
            .GetProperty("error")
            .GetString() ?? "unknown";

        Console.WriteLine(
            $"Wrong client_secret: HTTP {(int)invalidResponse.StatusCode}, {errorName}");
    }

    // Verify access to the API with a valid Bearer token.
    await EnsureAccessTokenAsync();

    using var sessionsResponse = await httpClient.GetAsync("api/sessions");

    Console.WriteLine(
        $"GET /api/sessions with token: HTTP {(int)sessionsResponse.StatusCode}");

    sessionsResponse.EnsureSuccessStatusCode();

    string sessionsJson = await sessionsResponse.Content.ReadAsStringAsync();
    Console.WriteLine($"Sessions: {sessionsJson}");
}
