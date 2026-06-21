namespace AuthApi.Models;

/// <summary>
/// A single refresh token in a rotation chain. Only the SHA-256 hash of the
/// actual token value is ever stored — the raw value exists only in the
/// httpOnly cookie on the client and briefly in memory on the server.
/// </summary>
public class RefreshToken
{
    public int Id { get; set; }

    public int UserId { get; set; }

    public User User { get; set; } = null!;

    public string TokenHash { get; set; } = string.Empty;

    public DateTime ExpiresAtUtc { get; set; }

    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    public string? CreatedByIp { get; set; }

    public DateTime? RevokedAtUtc { get; set; }

    public string? RevokedByIp { get; set; }

    // Links to the token that replaced this one when it was rotated.
    public string? ReplacedByTokenHash { get; set; }

    public string? ReasonRevoked { get; set; }

    public bool IsExpired => DateTime.UtcNow >= ExpiresAtUtc;

    public bool IsActive => RevokedAtUtc == null && !IsExpired;
}
