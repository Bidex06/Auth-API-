using Microsoft.EntityFrameworkCore;

using AuthApi.Data;
using AuthApi.Models;

namespace AuthApi.Startup;

/// <summary>
/// On startup, ensures the email configured under Admin:SeedEmail (if any) has the
/// Admin role. This gives you a way to bootstrap the very first admin account without
/// hand-editing the database — register normally with that email, then restart the API.
/// </summary>
public static class AdminSeeder
{
    public static async Task EnsureSeedAdminAsync(IServiceProvider services, IConfiguration configuration, ILogger logger)
    {
        var seedEmail = configuration["Admin:SeedEmail"];

        if (string.IsNullOrWhiteSpace(seedEmail))
        {
            return;
        }

        using var scope = services.CreateScope();
        var context = scope.ServiceProvider.GetRequiredService<AppDbContext>();

        var user = await context.Users.FirstOrDefaultAsync(u => u.Email == seedEmail);

        if (user == null)
        {
            logger.LogInformation(
                "Admin:SeedEmail is set to {Email} but no matching user exists yet. " +
                "Register that account, then restart the API to promote it.", seedEmail);
            return;
        }

        if (user.Role != Roles.Admin)
        {
            user.Role = Roles.Admin;
            await context.SaveChangesAsync();
            logger.LogInformation("Promoted {Email} to Admin via Admin:SeedEmail.", seedEmail);
        }
    }
}
