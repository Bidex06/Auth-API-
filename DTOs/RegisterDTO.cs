using System.ComponentModel.DataAnnotations;

namespace AuthApi.DTOs;

public class RegisterDTO
{
    [Required, MaxLength(100)]
    public string Fullname { get; set; } = string.Empty;

    [Required, EmailAddress, MaxLength(256)]
    public string Email { get; set; } = string.Empty;

    [Required, MaxLength(150)]
    public string School { get; set; } = string.Empty;

    [Required, MinLength(8, ErrorMessage = "Password must be at least 8 characters.")]
    public string Password { get; set; } = string.Empty;
}
