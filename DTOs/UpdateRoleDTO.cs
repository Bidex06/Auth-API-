using System.ComponentModel.DataAnnotations;

namespace AuthApi.DTOs;

public class UpdateRoleDTO
{
    [Required]
    public string Role { get; set; } = string.Empty;
}
