using Microsoft.EntityFrameworkCore;

using AuthApi.Data;
using AuthApi.DTOs;
using AuthApi.Models;

namespace AuthApi.Services;

public enum AuthErrorCode
{
    EmailTaken,
    InvalidCredentials,
    AccountLocked,
    InvalidRefreshToken,
    RefreshTokenExpired,
    SessionRevoked,
    GoogleTokenInvalid,
}

public class AuthError
{
    public AuthErrorCode Code { get; }
    public string Message { get; }

    public AuthError(AuthErrorCode code, string message)
    {
        Code = code;
        Message = message;
    }
}

public class AuthResult
{
    public bool Succeeded { get; }
    public AuthError? Error { get; }
    public AuthResponseDTO? Response { get; }
    public string? RawRefreshToken { get; }
    public DateTime? RefreshTokenExpiresAtUtc { get; }

    private AuthResult(bool succeeded, AuthError? error, AuthResponseDTO? response,
        string? rawRefreshToken, DateTime? refreshExpiresAtUtc)
    {
        Succeeded = succeeded;
        Error = error;
        Response = response;
        RawRefreshToken = rawRefreshToken;
        RefreshTokenExpiresAtUtc = refreshExpiresAtUtc;
    }

    public static AuthResult Fail(AuthErrorCode code, string message) =>
        new(false, new AuthError(code, message), null, null, null);

    public static AuthResult Ok(AuthResponseDTO response, string rawRefreshToken, DateTime refreshExpiresAtUtc) =>
        new(true, null, response, rawRefreshToken, refreshExpiresAtUtc);
}

public class AuthService
{
    private const int MaxFailedAttempts = 5;
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(15);

    private readonly AppDbContext _context;
    private readonly TokenService _tokenService;
    private readonly GoogleAuthService _googleAuthService;
    private readonly ILogger<AuthService> _logger;

    public AuthService(
        AppDbContext context,
        TokenService tokenService,
        GoogleAuthService googleAuthService,
        ILogger<AuthService> logger)
    {
        _context = context;
        _tokenService = tokenService;
        _googleAuthService = googleAuthService;
        _logger = logger;
    }

    public async Task<(bool Succeeded, AuthError? Error, User? User)> RegisterAsync(RegisterDTO dto)
    {
        var existingUser = await _context.Users.FirstOrDefaultAsync(x => x.Email == dto.Email);

        if (existingUser != null)
        {
            return (false, new AuthError(AuthErrorCode.EmailTaken, "Email already exists."), null);
        }

        var user = new User
        {
            Fullname = dto.Fullname,
            Email = dto.Email,
            School = dto.School,
            PasswordHash = BCrypt.Net.BCrypt.HashPassword(dto.Password),
            Role = Roles.User,
        };

        _context.Users.Add(user);
        await _context.SaveChangesAsync();

        _logger.LogInformation("New user registered: {Email}", user.Email);

        return (true, null, user);
    }

    public async Task<AuthResult> LoginAsync(LoginDTO dto, string? ip)
    {
        var user = await _context.Users.FirstOrDefaultAsync(x => x.Email == dto.Email);

        // Same generic message whether the email doesn't exist or the password is wrong,
        // so we don't leak which emails are registered.
        if (user == null || user.PasswordHash == null)
        {
            return AuthResult.Fail(AuthErrorCode.InvalidCredentials, "Invalid email or password.");
        }

        if (user.LockoutEndUtc.HasValue && user.LockoutEndUtc.Value > DateTime.UtcNow)
        {
            var minutesLeft = Math.Ceiling((user.LockoutEndUtc.Value - DateTime.UtcNow).TotalMinutes);
            _logger.LogWarning("Login blocked for locked-out account: {Email}", dto.Email);
            return AuthResult.Fail(
                AuthErrorCode.AccountLocked,
                $"Too many failed attempts. Try again in {minutesLeft} minute(s)."
            );
        }

        var validPassword = BCrypt.Net.BCrypt.Verify(dto.Password, user.PasswordHash);

        if (!validPassword)
        {
            user.FailedLoginAttempts++;

            if (user.FailedLoginAttempts >= MaxFailedAttempts)
            {
                user.LockoutEndUtc = DateTime.UtcNow.Add(LockoutDuration);
                _logger.LogWarning("Account locked after {Count} failed attempts: {Email}",
                    user.FailedLoginAttempts, user.Email);
            }

            await _context.SaveChangesAsync();
            return AuthResult.Fail(AuthErrorCode.InvalidCredentials, "Invalid email or password.");
        }

        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;
        await _context.SaveChangesAsync();

        return await IssueTokensAsync(user, ip);
    }

    public async Task<AuthResult> GoogleLoginAsync(string idToken, string? ip)
    {
        var payload = await _googleAuthService.ValidateAsync(idToken);

        if (payload == null)
        {
            return AuthResult.Fail(AuthErrorCode.GoogleTokenInvalid, "Could not verify Google sign-in.");
        }

        var user = await _context.Users.FirstOrDefaultAsync(x => x.Email == payload.Email);

        if (user == null)
        {
            user = new User
            {
                Fullname = payload.Name ?? payload.Email,
                Email = payload.Email,
                School = "—",
                PasswordHash = null,
                IsExternalAccount = true,
                Role = Roles.User,
            };

            _context.Users.Add(user);
            await _context.SaveChangesAsync();
            _logger.LogInformation("New user registered via Google: {Email}", user.Email);
        }

        return await IssueTokensAsync(user, ip);
    }

    public async Task<AuthResult> RefreshAsync(string? rawRefreshToken, string? ip)
    {
        if (string.IsNullOrEmpty(rawRefreshToken))
        {
            return AuthResult.Fail(AuthErrorCode.InvalidRefreshToken, "No refresh token provided.");
        }

        var tokenHash = _tokenService.HashToken(rawRefreshToken);

        var existingToken = await _context.RefreshTokens
            .Include(rt => rt.User)
            .FirstOrDefaultAsync(rt => rt.TokenHash == tokenHash);

        if (existingToken == null)
        {
            return AuthResult.Fail(AuthErrorCode.InvalidRefreshToken, "Refresh token not recognized.");
        }

        // Reuse detection: a previously-rotated-away token being presented again
        // is a strong signal of token theft. Revoke the entire chain for this user.
        if (existingToken.RevokedAtUtc != null)
        {
            _logger.LogWarning(
                "Refresh token reuse detected for user {UserId} — revoking all active sessions.",
                existingToken.UserId
            );

            await RevokeAllActiveTokensAsync(existingToken.UserId, ip, "Reuse detected");

            return AuthResult.Fail(
                AuthErrorCode.SessionRevoked,
                "This session was revoked for security reasons. Please log in again."
            );
        }

        if (existingToken.IsExpired)
        {
            return AuthResult.Fail(AuthErrorCode.RefreshTokenExpired, "Session expired. Please log in again.");
        }

        // Rotate: revoke the presented token, issue a fresh pair.
        var rawNewToken = _tokenService.GenerateRefreshTokenValue();
        var newTokenHash = _tokenService.HashToken(rawNewToken);

        existingToken.RevokedAtUtc = DateTime.UtcNow;
        existingToken.RevokedByIp = ip;
        existingToken.ReasonRevoked = "Rotated";
        existingToken.ReplacedByTokenHash = newTokenHash;

        var newRefreshToken = new RefreshToken
        {
            UserId = existingToken.UserId,
            TokenHash = newTokenHash,
            ExpiresAtUtc = DateTime.UtcNow.AddDays(_tokenService.RefreshTokenDays),
            CreatedByIp = ip,
        };

        _context.RefreshTokens.Add(newRefreshToken);
        await _context.SaveChangesAsync();

        var (accessToken, expiresAtUtc) = _tokenService.CreateAccessToken(existingToken.User);

        return AuthResult.Ok(
            new AuthResponseDTO
            {
                AccessToken = accessToken,
                AccessTokenExpiresAtUtc = expiresAtUtc,
                User = ToUserDTO(existingToken.User),
            },
            rawNewToken,
            newRefreshToken.ExpiresAtUtc
        );
    }

    public async Task RevokeAsync(string? rawRefreshToken, string? ip)
    {
        if (string.IsNullOrEmpty(rawRefreshToken)) return;

        var tokenHash = _tokenService.HashToken(rawRefreshToken);
        var token = await _context.RefreshTokens.FirstOrDefaultAsync(rt => rt.TokenHash == tokenHash);

        if (token is { RevokedAtUtc: null })
        {
            token.RevokedAtUtc = DateTime.UtcNow;
            token.RevokedByIp = ip;
            token.ReasonRevoked = "Logged out";
            await _context.SaveChangesAsync();
        }
    }

    private async Task RevokeAllActiveTokensAsync(int userId, string? ip, string reason)
    {
        var activeTokens = await _context.RefreshTokens
            .Where(rt => rt.UserId == userId && rt.RevokedAtUtc == null)
            .ToListAsync();

        foreach (var t in activeTokens)
        {
            t.RevokedAtUtc = DateTime.UtcNow;
            t.RevokedByIp = ip;
            t.ReasonRevoked = reason;
        }

        await _context.SaveChangesAsync();
    }

    private async Task<AuthResult> IssueTokensAsync(User user, string? ip)
    {
        var (accessToken, expiresAtUtc) = _tokenService.CreateAccessToken(user);

        var rawRefreshToken = _tokenService.GenerateRefreshTokenValue();
        var refreshToken = new RefreshToken
        {
            UserId = user.Id,
            TokenHash = _tokenService.HashToken(rawRefreshToken),
            ExpiresAtUtc = DateTime.UtcNow.AddDays(_tokenService.RefreshTokenDays),
            CreatedByIp = ip,
        };

        _context.RefreshTokens.Add(refreshToken);
        await _context.SaveChangesAsync();

        return AuthResult.Ok(
            new AuthResponseDTO
            {
                AccessToken = accessToken,
                AccessTokenExpiresAtUtc = expiresAtUtc,
                User = ToUserDTO(user),
            },
            rawRefreshToken,
            refreshToken.ExpiresAtUtc
        );
    }

    public static UserDTO ToUserDTO(User user) => new()
    {
        Id = user.Id,
        Fullname = user.Fullname,
        Email = user.Email,
        School = user.School,
        Role = user.Role,
        IsExternalAccount = user.IsExternalAccount,
    };
}
