namespace AuthApi.Models;

public class User
{
    public int Id { get; set; }

    public string Fullname { get; set; } = string.Empty;

    public string Email { get; set; } = string.Empty;

    public string School { get; set; } = string.Empty;

    // Nullable because Google-authenticated users never set a password
    public string? PasswordHash { get; set; }

    public string Role { get; set; } = Roles.User;

    // True for accounts created via Google Sign-In
    public bool IsExternalAccount { get; set; } = false;

    public DateTime CreatedAtUtc { get; set; } = DateTime.UtcNow;

    // --- Brute-force protection ---
    public int FailedLoginAttempts { get; set; } = 0;

    public DateTime? LockoutEndUtc { get; set; }

    public ICollection<RefreshToken> RefreshTokens { get; set; } = new List<RefreshToken>();
}

public static class Roles
{
    public const string User = "User";
    public const string Admin = "Admin";
}
