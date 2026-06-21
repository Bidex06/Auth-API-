using Google.Apis.Auth;

namespace AuthApi.Services;

public class GoogleAuthService
{
    private readonly IConfiguration _configuration;
    private readonly ILogger<GoogleAuthService> _logger;

    public GoogleAuthService(IConfiguration configuration, ILogger<GoogleAuthService> logger)
    {
        _configuration = configuration;
        _logger = logger;
    }

    /// <summary>
    /// Verifies a Google ID token (obtained client-side via Google Identity Services)
    /// against Google's public keys and our configured Client ID.
    /// Returns null if the token is invalid, expired, or issued for a different audience.
    /// </summary>
    public async Task<GoogleJsonWebSignature.Payload?> ValidateAsync(string idToken)
    {
        var clientId = _configuration["Google:ClientId"];

        if (string.IsNullOrWhiteSpace(clientId))
        {
            _logger.LogError("Google:ClientId is not configured.");
            return null;
        }

        try
        {
            var settings = new GoogleJsonWebSignature.ValidationSettings
            {
                Audience = new[] { clientId },
            };

            return await GoogleJsonWebSignature.ValidateAsync(idToken, settings);
        }
        catch (InvalidJwtException ex)
        {
            _logger.LogWarning(ex, "Rejected an invalid Google ID token.");
            return null;
        }
    }
}
