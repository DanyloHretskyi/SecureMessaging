using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using SecureMessaging.Api.Filters;
using SecureMessaging.Api.Services;
using SecureMessaging.Core.Models;
using SecureMessaging.Core.Services;

namespace SecureMessaging.Api.Controllers;

[ApiController]
[Route("api/messages")]
public class MessagesController : ControllerBase
{
    private readonly IAesService _aesService;
    private readonly AesSessionStore _sessionStore;

    public MessagesController(IAesService aesService, AesSessionStore sessionStore)
    {
        _aesService = aesService;
        _sessionStore = sessionStore;
    }

    [HttpPost("send")]
    [ServiceFilter(typeof(SessionExpirationFilter))]
    public IActionResult SendMessage(
        [FromHeader(Name = "x-session-id")] string? sessionId,
        [FromHeader(Name = "x-hash")] string? messageHash,
        [FromBody] EncryptedMessageRequest request)
    {
        // Validate the session ID
        if (string.IsNullOrWhiteSpace(sessionId))
            return BadRequest("Session ID is required.");
        
        // Validate the message hash
        if (string.IsNullOrWhiteSpace(messageHash))
            return BadRequest("Message hash is required.");

        // Find the AES key associated with the session
        var session = _sessionStore.GetSession(sessionId);

        if (session is null)
            return Unauthorized("Session not found.");

        if (string.IsNullOrWhiteSpace(request.CipherText))
            return BadRequest("Encrypted message is required.");

        try
        {
            // Decrypt the incoming message using AES
            string plainText = _aesService.Decrypt(session.AesKey, request.CipherText);

            // Calculate the SHA-256 hash of the decrypted message
            byte[] calculatedHash = SHA256.HashData(Encoding.UTF8.GetBytes(plainText));

            // Decode the hash received from the client
            byte[] receivedHash = Convert.FromBase64String(messageHash);

            // Compare the received and calculated hashes
            if (!CryptographicOperations.FixedTimeEquals(calculatedHash, receivedHash))
            {
                return BadRequest("Message integrity check failed.");
            }

            // Add the server's current UTC time to the message
            string responseText =
                $"{plainText} | Received at: {DateTimeOffset.UtcNow:O}";

            // Encrypt the response using the same AES key
            string encryptedResponse = _aesService.Encrypt(
                session.AesKey, responseText);

            // Return the encrypted response to the client
            return Ok(new EncryptedMessageResponse
            {
                CipherText = encryptedResponse
            });
        }
        catch (CryptographicException)
        {
            return BadRequest("Invalid encrypted message.");
        }
        catch (FormatException)
        {
            return BadRequest("Invalid encrypted message.");
        }
    }
}
