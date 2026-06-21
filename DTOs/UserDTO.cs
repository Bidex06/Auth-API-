namespace AuthApi.DTOs;

public class UserDTO
{
    public int Id { get; set; }
    public string Fullname { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string School { get; set; } = string.Empty;
    public string Role { get; set; } = string.Empty;
    public bool IsExternalAccount { get; set; }
}
