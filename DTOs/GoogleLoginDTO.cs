using System.ComponentModel.DataAnnotations;

namespace AuthApi.DTOs;

public class GoogleLoginDTO
{
    /// <summary>The ID token returned by Google Identity Services on the frontend.</summary>
    [Required]
    public string IdToken { get; set; } = string.Empty;
}
