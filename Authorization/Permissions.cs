using AuthApi.Models;

namespace AuthApi.Authorization;

/// <summary>
/// Maps each role to the permission strings it carries. Permissions are
/// embedded in the JWT as claims, so authorization checks don't need a
/// database round-trip — and policies can be defined in terms of what a
/// user can *do* rather than what role they happen to hold.
/// </summary>
public static class Permissions
{
    public const string UsersRead = "users.read";
    public const string UsersManage = "users.manage";
    public const string ProfileRead = "profile.read";

    private static readonly Dictionary<string, string[]> RolePermissions = new()
    {
        [Roles.Admin] = new[] { UsersRead, UsersManage, ProfileRead },
        [Roles.User] = new[] { ProfileRead },
    };

    public static string[] ForRole(string role) =>
        RolePermissions.TryGetValue(role, out var perms) ? perms : Array.Empty<string>();
}
