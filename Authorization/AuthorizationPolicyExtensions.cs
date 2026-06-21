using Microsoft.AspNetCore.Authorization;

namespace AuthApi.Authorization;

public static class AuthorizationPolicyExtensions
{
    public static AuthorizationOptions AddPermissionPolicies(this AuthorizationOptions options)
    {
        options.AddPolicy(Permissions.UsersRead, policy =>
            policy.Requirements.Add(new PermissionRequirement(Permissions.UsersRead)));

        options.AddPolicy(Permissions.UsersManage, policy =>
            policy.Requirements.Add(new PermissionRequirement(Permissions.UsersManage)));

        options.AddPolicy(Permissions.ProfileRead, policy =>
            policy.Requirements.Add(new PermissionRequirement(Permissions.ProfileRead)));

        return options;
    }
}
