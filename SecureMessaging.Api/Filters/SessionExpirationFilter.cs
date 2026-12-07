using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using SecureMessaging.Api.Services;

namespace SecureMessaging.Api.Filters;

public class SessionExpirationFilter : IAsyncActionFilter
{
    private readonly AesSessionStore _sessionStore;

    public SessionExpirationFilter(AesSessionStore sessionStore)
    {
        _sessionStore = sessionStore;
    }

    public async Task OnActionExecutionAsync(ActionExecutingContext context, ActionExecutionDelegate next)
    {
        string? sessionId = context.HttpContext.Request.Headers["x-session-id"].FirstOrDefault();

        if (!string.IsNullOrWhiteSpace(sessionId))
        {
            var session = _sessionStore.GetSession(sessionId);

            if (session is not null && DateTimeOffset.UtcNow >= session.ExpiresAt)
            {
                context.Result = new ObjectResult("Session expired.")
                {
                    StatusCode = 440
                };

                return;
            }
        }

        await next();
    }
}
