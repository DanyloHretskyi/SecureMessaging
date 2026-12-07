using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Authorization;
using Microsoft.IdentityModel.Tokens;
using SecureMessaging.Api.Filters;
using SecureMessaging.Api.Services;
using SecureMessaging.Api.Models;
using SecureMessaging.Core.Services;

var builder = WebApplication.CreateBuilder(args);

// Configure JWT Bearer authentication
builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Authority = builder.Configuration["Keycloak:Authority"];
        options.Audience = builder.Configuration["Keycloak:Audience"];

        // Allow HTTP metadata only for local development
        options.RequireHttpsMetadata = false;

        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true
        };
    });

// Require authentication for API requests
builder.Services.AddAuthorization(options =>
{
    options.FallbackPolicy = new AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser()
        .Build();
});


// Register application services
builder.Services.AddSingleton<IRsaService, RsaService>();
builder.Services.AddSingleton<IAesService, AesService>();

builder.Services.AddSingleton<RsaKeyStore>();
builder.Services.AddSingleton<AesSessionStore>();
builder.Services.AddScoped<SessionExpirationFilter>();
// Configure session settings from appsettings.json (configuration-driven approach)
builder.Services.Configure<SessionSettings>(builder.Configuration.GetSection("Session"));

// Register controllers and Swagger
builder.Services.AddControllers();
builder.Services.AddSwaggerGen();

// Allow requests from the React application
builder.Services.AddCors(options =>
{
    options.AddPolicy("ReactClient", policy =>
    {
        policy.WithOrigins("http://localhost:4200")
            .AllowAnyHeader()
            .AllowAnyMethod();
    });
});


var app = builder.Build();

// Enable Swagger in development
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();

app.UseRouting();

app.UseCors("ReactClient");

app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

app.Run();
