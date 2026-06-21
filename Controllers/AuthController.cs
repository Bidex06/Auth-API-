using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

using AuthApi.Authorization;
using AuthApi.Data;
using AuthApi.DTOs;
using AuthApi.Models;
using AuthApi.Services;

namespace AuthApi.Controllers;

/// <summary>Registration, login, token refresh, and account management.</summary>
[ApiController]
[Route("api/[controller]")]
[Produces("application/json")]
public class AuthController : ControllerBase
{
    private const string RefreshCookieName = "refreshToken";

    private readonly AppDbContext _context;
    private readonly AuthService _authService;
    private readonly IWebHostEnvironment _environment;
    private readonly ILogger<AuthController> _logger;

    public AuthController(
        AppDbContext context,
        AuthService authService,
        IWebHostEnvironment environment,
        ILogger<AuthController> logger)
    {
        _context = context;
        _authService = authService;
        _environment = environment;
        _logger = logger;
    }

    /// <summary>Creates a new account.</summary>
    /// <response code="200">Account created.</response>
    /// <response code="400">Email already registered, or validation failed.</response>
    [HttpPost("register")]
    [EnableRateLimiting("auth")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> Register(RegisterDTO dto)
    {
        var (succeeded, error, _) = await _authService.RegisterAsync(dto);

        if (!succeeded)
        {
            return BadRequest(new { error = error!.Message });
        }

        return Ok(new { message = "Account created successfully." });
    }

    /// <summary>Logs in with email and password, returning an access token and setting a refresh-token cookie.</summary>
    /// <response code="200">Login succeeded.</response>
    /// <response code="401">Invalid email or password.</response>
    /// <response code="423">Account temporarily locked after too many failed attempts.</response>
    [HttpPost("login")]
    [EnableRateLimiting("auth")]
    [ProducesResponseType(typeof(AuthResponseDTO), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status423Locked)]
    public async Task<IActionResult> Login(LoginDTO dto)
    {
        var result = await _authService.LoginAsync(dto, GetClientIp());
        return HandleAuthResult(result);
    }

    /// <summary>Exchanges a Google ID token (from Google Identity Services on the frontend) for a session.</summary>
    /// <response code="200">Login succeeded — creates the account on first sign-in.</response>
    /// <response code="401">The Google token could not be verified.</response>
    [HttpPost("google")]
    [EnableRateLimiting("auth")]
    [ProducesResponseType(typeof(AuthResponseDTO), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> GoogleLogin(GoogleLoginDTO dto)
    {
        var result = await _authService.GoogleLoginAsync(dto.IdToken, GetClientIp());
        return HandleAuthResult(result);
    }

    /// <summary>
    /// Rotates the refresh token (read from the httpOnly cookie) and issues a new access token.
    /// </summary>
    /// <response code="200">A new access token was issued and the refresh cookie was rotated.</response>
    /// <response code="401">The refresh token is missing, invalid, or expired.</response>
    [HttpPost("refresh")]
    [ProducesResponseType(typeof(AuthResponseDTO), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Refresh()
    {
        var rawToken = Request.Cookies[RefreshCookieName];
        var result = await _authService.RefreshAsync(rawToken, GetClientIp());
        return HandleAuthResult(result);
    }

    /// <summary>Revokes the current refresh token and clears the session cookie.</summary>
    [HttpPost("logout")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    public async Task<IActionResult> Logout()
    {
        var rawToken = Request.Cookies[RefreshCookieName];
        await _authService.RevokeAsync(rawToken, GetClientIp());
        Response.Cookies.Delete(RefreshCookieName);
        return Ok(new { message = "Logged out." });
    }

    /// <summary>Returns the currently authenticated user's profile.</summary>
    [Authorize(Policy = Permissions.ProfileRead)]
    [HttpGet("me")]
    [ProducesResponseType(typeof(UserDTO), StatusCodes.Status200OK)]
    public async Task<IActionResult> Me()
    {
        var userId = int.Parse(User.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)!.Value);
        var user = await _context.Users.FindAsync(userId);

        if (user == null) return NotFound();

        return Ok(AuthService.ToUserDTO(user));
    }

    /// <summary>Admin only — lists all registered users.</summary>
    [Authorize(Policy = Permissions.UsersRead)]
    [HttpGet("users")]
    [ProducesResponseType(typeof(List<UserDTO>), StatusCodes.Status200OK)]
    public async Task<IActionResult> ListUsers()
    {
        var users = await _context.Users
            .OrderBy(u => u.Id)
            .Select(u => new UserDTO
            {
                Id = u.Id,
                Fullname = u.Fullname,
                Email = u.Email,
                School = u.School,
                Role = u.Role,
                IsExternalAccount = u.IsExternalAccount,
            })
            .ToListAsync();

        return Ok(users);
    }

    /// <summary>Admin only — promotes or demotes a user's role.</summary>
    /// <response code="200">Role updated.</response>
    /// <response code="400">Unrecognized role.</response>
    /// <response code="404">User not found.</response>
    [Authorize(Policy = Permissions.UsersManage)]
    [HttpPatch("users/{id:int}/role")]
    [ProducesResponseType(StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    [ProducesResponseType(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> UpdateUserRole(int id, UpdateRoleDTO dto)
    {
        if (dto.Role != Roles.User && dto.Role != Roles.Admin)
        {
            return BadRequest(new { error = $"Role must be '{Roles.User}' or '{Roles.Admin}'." });
        }

        var user = await _context.Users.FindAsync(id);
        if (user == null) return NotFound();

        user.Role = dto.Role;
        await _context.SaveChangesAsync();

        _logger.LogInformation("User {UserId} role changed to {Role} by {AdminEmail}",
            id, dto.Role, User.FindFirst(System.Security.Claims.ClaimTypes.Email)?.Value);

        return Ok(new { message = "Role updated." });
    }

    // --- helpers ---

    private IActionResult HandleAuthResult(AuthResult result)
    {
        if (!result.Succeeded)
        {
            var statusCode = result.Error!.Code switch
            {
                AuthErrorCode.AccountLocked => StatusCodes.Status423Locked,
                AuthErrorCode.EmailTaken => StatusCodes.Status400BadRequest,
                _ => StatusCodes.Status401Unauthorized,
            };

            return StatusCode(statusCode, new { error = result.Error.Message });
        }

        SetRefreshTokenCookie(result.RawRefreshToken!, result.RefreshTokenExpiresAtUtc!.Value);
        return Ok(result.Response);
    }

    private void SetRefreshTokenCookie(string rawToken, DateTime expiresAtUtc)
    {
        Response.Cookies.Append(RefreshCookieName, rawToken, new CookieOptions
        {
            HttpOnly = true,
            Secure = !_environment.IsDevelopment(),
            SameSite = _environment.IsDevelopment() ? SameSiteMode.Lax : SameSiteMode.None,
            Expires = expiresAtUtc,
            Path = "/api/auth",
        });
    }

    private string? GetClientIp() => HttpContext.Connection.RemoteIpAddress?.ToString();
}
