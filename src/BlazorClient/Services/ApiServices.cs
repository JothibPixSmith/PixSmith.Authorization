using System.Net.Http.Json;
using System.Text.Json;

namespace PixSmith.Authorization.BlazorClient.Services;

// ─── Models ────────────────────────────────────────────────────────────────

public sealed record DashboardStatsModel(
    int TotalUsers, int ActiveUsers, int LockedUsers,
    int TotalClients, int ActiveClients,
    List<RecentLoginModel> RecentLogins);

public sealed record RecentLoginModel(string Username, string Email, DateTimeOffset LoginAt);

public sealed record UserModel(
    Guid Id, string Username, string Email,
    string? FirstName, string? LastName, string FullName,
    bool EmailConfirmed, bool TwoFactorEnabled,
    bool IsActive, bool IsLocked,
    DateTimeOffset CreatedAt, DateTimeOffset? LastLoginAt,
    string? ProfilePictureUrl, List<string> Roles);

public sealed record UserPagedResultModel(
    List<UserModel> Items, int TotalCount, int Page, int PageSize)
{
    public int TotalPages => (int)Math.Ceiling((double)TotalCount / PageSize);
}

public sealed record OAuthClientModel(
    Guid Id, string ClientId, string DisplayName, string? Description,
    string ClientType, bool IsActive, bool RequirePkce, bool AllowOfflineAccess,
    int AccessTokenLifetimeSeconds,
    List<string> RedirectUris, List<string> AllowedScopes,
    List<string> AllowedGrantTypes, DateTimeOffset CreatedAt);

public sealed class CreateClientFormModel
{
    public string DisplayName { get; set; } = string.Empty;
    public string? Description { get; set; }
    public string ClientType { get; set; } = "Confidential";
    public List<string> RedirectUris { get; set; } = [];
    public List<string> AllowedScopes { get; set; } = ["openid", "profile", "email", "api"];
    public List<string> AllowedGrantTypes { get; set; } = ["authorization_code", "refresh_token"];
}

public sealed record CreateClientResponseModel(Guid Id, string ClientId, string ClientSecret, string DisplayName);

public sealed record RoleModel(Guid Id, string Name);

public sealed record ClaimModel(string Type, string Value);

public sealed class AdminUpdateUserFormModel
{
    public string Username { get; set; } = string.Empty;
    public string Email { get; set; } = string.Empty;
    public string? FirstName { get; set; }
    public string? LastName { get; set; }
    public bool EmailConfirmed { get; set; }
}

public sealed record TenantModel(
    Guid Id, string Name, string Slug, string? Description,
    bool IsActive, DateTimeOffset CreatedAt);

public sealed record TenantMemberModel(
    Guid MembershipId,
    Guid UserId,
    string Username,
    string Email,
    bool IsActive,
    List<string> Roles,
    Dictionary<string, List<string>> ApplicationRoles,
    DateTimeOffset CreatedAt,
    Dictionary<string, string?> DeniedApplications);

public sealed record TenantApplicationModel(
    Guid Id,
    Guid TenantId,
    string ClientId,
    string? DisplayName,
    bool IsActive,
    DateTimeOffset CreatedAt);

public sealed class CreateTenantFormModel
{
    public string Name { get; set; } = string.Empty;
    public string? Description { get; set; }
}

// ─── Admin API Service ─────────────────────────────────────────────────────

public interface IAdminApiService
{
    Task<DashboardStatsModel> GetDashboardStatsAsync();
    Task<UserPagedResultModel> GetUsersAsync(int page = 1, int pageSize = 20);
    Task UnlockUserAsync(Guid id);
    Task ActivateUserAsync(Guid id);
    Task DeactivateUserAsync(Guid id);
    Task AssignRoleAsync(Guid id, string role);
    Task RemoveRoleAsync(Guid id, string role);
    Task DeleteUserAsync(Guid id);
    Task<UserModel> UpdateUserAsync(Guid id, AdminUpdateUserFormModel model);
    Task ResetPasswordAsync(Guid id, string newPassword);
    Task<List<ClaimModel>> GetClaimsAsync(Guid id);
    Task AddClaimAsync(Guid id, string type, string value);
    Task RemoveClaimAsync(Guid id, string type, string value);
    Task<IEnumerable<RoleModel>> GetRolesAsync();
    Task<RoleModel> CreateRoleAsync(string name);
    Task DeleteRoleAsync(string name);
    Task<IEnumerable<OAuthClientModel>> GetClientsAsync();
    Task<CreateClientResponseModel> CreateClientAsync(CreateClientFormModel model);
    Task DeleteClientAsync(Guid id);
    Task ActivateClientAsync(Guid id);
    Task DeactivateClientAsync(Guid id);
}

public sealed class AdminApiService(HttpClient http) : IAdminApiService
{
    public async Task<DashboardStatsModel> GetDashboardStatsAsync() =>
        await http.GetFromJsonAsync<DashboardStatsModel>("api/admin/dashboard")
        ?? throw new InvalidOperationException("Failed to load dashboard stats.");

    public async Task<UserPagedResultModel> GetUsersAsync(int page = 1, int pageSize = 20) =>
        await http.GetFromJsonAsync<UserPagedResultModel>($"api/admin/users?page={page}&pageSize={pageSize}")
        ?? throw new InvalidOperationException("Failed to load users.");

    public Task UnlockUserAsync(Guid id) =>
        http.PostAsync($"api/admin/users/{id}/unlock", null).AsTask();

    public Task ActivateUserAsync(Guid id) =>
        http.PostAsync($"api/admin/users/{id}/activate", null).AsTask();

    public Task DeactivateUserAsync(Guid id) =>
        http.PostAsync($"api/admin/users/{id}/deactivate", null).AsTask();

    public Task AssignRoleAsync(Guid id, string role) =>
        http.PostAsJsonAsync($"api/admin/users/{id}/roles", new { roleName = role }).AsTask();

    public Task RemoveRoleAsync(Guid id, string role) =>
        http.DeleteAsync($"api/admin/users/{id}/roles/{Uri.EscapeDataString(role)}").AsTask();

    public Task DeleteUserAsync(Guid id) =>
        http.DeleteAsync($"api/admin/users/{id}").AsTask();

    public async Task<UserModel> UpdateUserAsync(Guid id, AdminUpdateUserFormModel model)
    {
        var response = await http.PutAsJsonAsync($"api/admin/users/{id}", new
        {
            model.Username,
            model.Email,
            model.FirstName,
            model.LastName,
            model.EmailConfirmed,
        });
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<UserModel>()
            ?? throw new InvalidOperationException("Failed to update user.");
    }

    public Task ResetPasswordAsync(Guid id, string newPassword) =>
        http.PostAsJsonAsync($"api/admin/users/{id}/reset-password", new { newPassword }).AsTask();

    public async Task<List<ClaimModel>> GetClaimsAsync(Guid id) =>
        await http.GetFromJsonAsync<List<ClaimModel>>($"api/admin/users/{id}/claims") ?? [];

    public Task AddClaimAsync(Guid id, string type, string value) =>
        http.PostAsJsonAsync($"api/admin/users/{id}/claims", new { type, value }).AsTask();

    public Task RemoveClaimAsync(Guid id, string type, string value) =>
        http.DeleteAsync(
            $"api/admin/users/{id}/claims?type={Uri.EscapeDataString(type)}&value={Uri.EscapeDataString(value)}")
        .AsTask();

    public async Task<IEnumerable<RoleModel>> GetRolesAsync() =>
        await http.GetFromJsonAsync<List<RoleModel>>("api/admin/roles") ?? [];

    public async Task<RoleModel> CreateRoleAsync(string name)
    {
        var response = await http.PostAsJsonAsync("api/admin/roles", new { name });
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<RoleModel>()
            ?? throw new InvalidOperationException("Failed to create role.");
    }

    public Task DeleteRoleAsync(string name) =>
        http.DeleteAsync($"api/admin/roles/{Uri.EscapeDataString(name)}").AsTask();

    public async Task<IEnumerable<OAuthClientModel>> GetClientsAsync() =>
        await http.GetFromJsonAsync<List<OAuthClientModel>>("api/admin/clients")
        ?? [];

    public async Task<CreateClientResponseModel> CreateClientAsync(CreateClientFormModel model)
    {
        var response = await http.PostAsJsonAsync("api/admin/clients", new
        {
            model.DisplayName,
            model.Description,
            model.ClientType,
            model.RedirectUris,
            AllowedScopes = model.AllowedScopes,
            AllowedGrantTypes = model.AllowedGrantTypes,
        });
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<CreateClientResponseModel>()
            ?? throw new InvalidOperationException("Failed to create client.");
    }

    public Task DeleteClientAsync(Guid id) =>
        http.DeleteAsync($"api/admin/clients/{id}").AsTask();

    public Task ActivateClientAsync(Guid id) =>
        http.PostAsync($"api/admin/clients/{id}/activate", null).AsTask();

    public Task DeactivateClientAsync(Guid id) =>
        http.PostAsync($"api/admin/clients/{id}/deactivate", null).AsTask();
}

// ─── OpenIddict App Models & Service ──────────────────────────────────────

public sealed record OidcAppModel(
    string ClientId,
    string? DisplayName,
    string ClientType,
    List<string> RedirectUris,
    List<string> PostLogoutRedirectUris,
    List<string> Permissions,
    List<string> Requirements,
    // CR-23. ConsentType is never null from the server — it reports the value the
    // authorization endpoint will use, so an application registered before CR-23 reads
    // "explicit". ResponseModes *is* null for such an application, and null means every mode
    // the server supports rather than none.
    string? ConsentType = null,
    List<string>? ResponseModes = null)
{
    public List<string> GrantTypes => Permissions
        .Where(p => p.StartsWith("gt:"))
        .Select(p => p[3..])
        .ToList();

    public List<string> Scopes => Permissions
        .Where(p => p.StartsWith("scp:"))
        .Select(p => p[4..])
        .ToList();

    public bool RequiresPkce => Requirements.Any(r => r.Contains("proof_key"));
}

public sealed class CreateOidcAppFormModel
{
    public string ClientId { get; set; } = string.Empty;
    public string? ClientSecret { get; set; }
    public string? DisplayName { get; set; }
    public string ClientType { get; set; } = "public";
    public List<string> RedirectUris { get; set; } = [];
    public List<string> PostLogoutRedirectUris { get; set; } = [];
    public List<string> Scopes { get; set; } = ["openid", "profile", "email"];
    public List<string> GrantTypes { get; set; } = ["authorization_code", "refresh_token"];

    /// <summary>
    /// Defaults to <c>explicit</c>: ask the user once, then remember. <c>implicit</c> never
    /// asks and is meant for first-party applications only — a public client configured that
    /// way is audited and named in the server's startup log.
    /// </summary>
    public string ConsentType { get; set; } = "explicit";

    /// <summary>
    /// The response modes this client may use. <c>query</c> alone is the default and what an
    /// ordinary code-flow client needs; <c>form_post</c> and <c>fragment</c> are added only
    /// when the application actually uses them (ASVS 5.0 10.4.12).
    /// </summary>
    public List<string> ResponseModes { get; set; } = ["query"];
}

public sealed class UpdateOidcAppFormModel
{
    public string? DisplayName { get; set; }
    public List<string> RedirectUris { get; set; } = [];
    public List<string> PostLogoutRedirectUris { get; set; } = [];
    public List<string> Scopes { get; set; } = [];
    public List<string> GrantTypes { get; set; } = [];

    /// <summary>
    /// Sent on every update, because the server reads an omitted value as a request for the
    /// default — editing an application's display name would otherwise put its consent type
    /// back to <c>explicit</c> and narrow its response modes to <c>query</c>, silently. The
    /// edit form is populated from the application's current values for that reason.
    /// </summary>
    public string ConsentType { get; set; } = "explicit";

    /// <inheritdoc cref="ConsentType"/>
    public List<string> ResponseModes { get; set; } = ["query"];
}

public interface IOidcAppApiService
{
    Task<List<OidcAppModel>> GetAppsAsync();
    Task<OidcAppModel> CreateAppAsync(CreateOidcAppFormModel model);
    Task UpdateAppAsync(string clientId, UpdateOidcAppFormModel model);
    Task DeleteAppAsync(string clientId);

    /// <summary>Returns the new secret — shown once, never retrievable again.</summary>
    Task<string> RotateSecretAsync(string clientId, string? chosenSecret);
}

public sealed class OidcAppApiService(HttpClient http) : IOidcAppApiService
{
    public async Task<List<OidcAppModel>> GetAppsAsync() =>
        await http.GetFromJsonAsync<List<OidcAppModel>>("api/admin/oidc-apps") ?? [];

    public async Task<OidcAppModel> CreateAppAsync(CreateOidcAppFormModel model)
    {
        var response = await http.PostAsJsonAsync("api/admin/oidc-apps", new
        {
            model.ClientId,
            model.ClientSecret,
            model.DisplayName,
            model.ClientType,
            model.RedirectUris,
            model.PostLogoutRedirectUris,
            model.Scopes,
            model.GrantTypes,
            model.ConsentType,
            model.ResponseModes,
        });
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<OidcAppModel>()
            ?? throw new InvalidOperationException("Failed to create application.");
    }

    public Task UpdateAppAsync(string clientId, UpdateOidcAppFormModel model) =>
        http.PutAsJsonAsync($"api/admin/oidc-apps/{Uri.EscapeDataString(clientId)}", new
        {
            model.DisplayName,
            model.RedirectUris,
            model.PostLogoutRedirectUris,
            model.Scopes,
            model.GrantTypes,
            model.ConsentType,
            model.ResponseModes,
        }).AsTask();

    public Task DeleteAppAsync(string clientId) =>
        http.DeleteAsync($"api/admin/oidc-apps/{Uri.EscapeDataString(clientId)}").AsTask();

    public async Task<string> RotateSecretAsync(string clientId, string? chosenSecret)
    {
        var response = await http.PostAsJsonAsync(
            $"api/admin/oidc-apps/{clientId}/rotate-secret",
            new { ClientSecret = string.IsNullOrWhiteSpace(chosenSecret) ? null : chosenSecret });

        if (!response.IsSuccessStatusCode)
        {
            string? message = null;
            try
            {
                var problem = await response.Content.ReadFromJsonAsync<JsonElement>();
                if (problem.TryGetProperty("error", out var error)) message = error.GetString();
            }
            catch { /* fall through to the status code */ }

            throw new InvalidOperationException(message ?? $"Rotation failed ({(int)response.StatusCode}).");
        }

        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        return body.GetProperty("clientSecret").GetString()
            ?? throw new InvalidOperationException("The server did not return a secret.");
    }

}

// ─── Tenant API Service ────────────────────────────────────────────────────

public interface ITenantApiService
{
    Task<IEnumerable<TenantModel>> GetTenantsAsync();
    Task<TenantModel> CreateTenantAsync(CreateTenantFormModel model);
    Task UpdateTenantAsync(Guid id, CreateTenantFormModel model);
    Task ActivateTenantAsync(Guid id);
    Task DeactivateTenantAsync(Guid id);
    Task DeleteTenantAsync(Guid id);

    // Membership and subscription management — see docs/MULTI-TENANCY.md
    Task<IEnumerable<TenantMemberModel>> GetMembersAsync(Guid tenantId);
    Task AddMemberAsync(Guid tenantId, Guid userId, List<string> roles);
    Task UpdateMemberAsync(Guid tenantId, Guid userId, bool isActive, List<string> roles,
                           Dictionary<string, List<string>> applicationRoles);
    Task RemoveMemberAsync(Guid tenantId, Guid userId);
    Task SetMemberApplicationAccessAsync(Guid tenantId, Guid userId, string clientId, bool isDenied, string? reason);

    Task<IEnumerable<TenantApplicationModel>> GetApplicationsAsync(Guid tenantId);
    Task AddApplicationAsync(Guid tenantId, string clientId);
    Task SetApplicationActiveAsync(Guid tenantId, string clientId, bool isActive);
    Task RemoveApplicationAsync(Guid tenantId, string clientId);
}

public sealed class TenantApiService(HttpClient http) : ITenantApiService
{
    public async Task<IEnumerable<TenantModel>> GetTenantsAsync() =>
        await http.GetFromJsonAsync<List<TenantModel>>("api/admin/tenants") ?? [];

    public async Task<TenantModel> CreateTenantAsync(CreateTenantFormModel model)
    {
        var response = await http.PostAsJsonAsync("api/admin/tenants", new { model.Name, model.Description });
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<TenantModel>()
            ?? throw new InvalidOperationException("Failed to create tenant.");
    }

    public Task UpdateTenantAsync(Guid id, CreateTenantFormModel model) =>
        http.PutAsJsonAsync($"api/admin/tenants/{id}", new { model.Name, model.Description }).AsTask();

    public Task ActivateTenantAsync(Guid id) =>
        http.PostAsync($"api/admin/tenants/{id}/activate", null).AsTask();

    public Task DeactivateTenantAsync(Guid id) =>
        http.PostAsync($"api/admin/tenants/{id}/deactivate", null).AsTask();

    public Task DeleteTenantAsync(Guid id) =>
        http.DeleteAsync($"api/admin/tenants/{id}").AsTask();

    // ── Members ──────────────────────────────────────────────────────────────

    public async Task<IEnumerable<TenantMemberModel>> GetMembersAsync(Guid tenantId) =>
        await http.GetFromJsonAsync<List<TenantMemberModel>>(
            $"api/admin/tenants/{tenantId}/members") ?? [];

    public async Task AddMemberAsync(Guid tenantId, Guid userId, List<string> roles)
    {
        var response = await http.PostAsJsonAsync(
            $"api/admin/tenants/{tenantId}/members", new { UserId = userId, Roles = roles });
        await ThrowOnErrorAsync(response);
    }

    public async Task UpdateMemberAsync(Guid tenantId, Guid userId, bool isActive,
        List<string> roles, Dictionary<string, List<string>> applicationRoles)
    {
        var response = await http.PutAsJsonAsync(
            $"api/admin/tenants/{tenantId}/members/{userId}",
            new { IsActive = isActive, Roles = roles, ApplicationRoles = applicationRoles });
        await ThrowOnErrorAsync(response);
    }

    public async Task RemoveMemberAsync(Guid tenantId, Guid userId) =>
        await ThrowOnErrorAsync(await http.DeleteAsync($"api/admin/tenants/{tenantId}/members/{userId}"));

    public async Task SetMemberApplicationAccessAsync(
        Guid tenantId, Guid userId, string clientId, bool isDenied, string? reason)
    {
        var response = await http.PutAsJsonAsync(
            $"api/admin/tenants/{tenantId}/members/{userId}/applications/{clientId}",
            new { IsDenied = isDenied, Reason = reason });
        await ThrowOnErrorAsync(response);
    }

    // ── Application subscriptions ────────────────────────────────────────────

    public async Task<IEnumerable<TenantApplicationModel>> GetApplicationsAsync(Guid tenantId) =>
        await http.GetFromJsonAsync<List<TenantApplicationModel>>(
            $"api/admin/tenants/{tenantId}/applications") ?? [];

    public async Task AddApplicationAsync(Guid tenantId, string clientId)
    {
        var response = await http.PostAsJsonAsync(
            $"api/admin/tenants/{tenantId}/applications", new { ClientId = clientId });
        await ThrowOnErrorAsync(response);
    }

    public async Task SetApplicationActiveAsync(Guid tenantId, string clientId, bool isActive)
    {
        var response = await http.PutAsJsonAsync(
            $"api/admin/tenants/{tenantId}/applications/{clientId}", new { IsActive = isActive });
        await ThrowOnErrorAsync(response);
    }

    public async Task RemoveApplicationAsync(Guid tenantId, string clientId) =>
        await ThrowOnErrorAsync(await http.DeleteAsync($"api/admin/tenants/{tenantId}/applications/{clientId}"));

    /// <summary>
    /// Surfaces the API's own error message instead of "Response status code does not
    /// indicate success" — these endpoints reject for reasons an admin can act on, such as
    /// an unknown client id or a duplicate membership.
    /// </summary>
    private static async Task ThrowOnErrorAsync(HttpResponseMessage response)
    {
        if (response.IsSuccessStatusCode) return;

        string? message = null;
        try
        {
            var problem = await response.Content.ReadFromJsonAsync<JsonElement>();
            if (problem.TryGetProperty("error", out var error))
                message = error.GetString();
        }
        catch { /* fall through to the status code */ }

        throw new InvalidOperationException(message ?? $"Request failed ({(int)response.StatusCode}).");
    }
}

// ─── Account API Service ───────────────────────────────────────────────────

public interface IAccountApiService
{
    Task<UserModel?> GetCurrentUserAsync();
    Task<string?> RegisterAsync(string username, string email, string password, string confirmPassword,
        string? firstName, string? lastName);
    Task<string?> ForgotPasswordAsync(string email);
    Task<string?> ResetPasswordAsync(string email, string token, string newPassword, string confirmNewPassword);
    Task<string?> ConfirmEmailAsync(string email, string token);
}

public sealed class AccountApiService(HttpClient http) : IAccountApiService
{
    public async Task<UserModel?> GetCurrentUserAsync() =>
        await http.GetFromJsonAsync<UserModel>("api/account/me");

    // These all return null on success, or a human-readable error message on failure —
    // null means success; a string is the error to show.

    public async Task<string?> RegisterAsync(string username, string email, string password, string confirmPassword,
        string? firstName, string? lastName)
    {
        var response = await http.PostAsJsonAsync("api/account/register", new
        {
            username,
            email,
            password,
            confirmPassword,
            firstName,
            lastName,
        });
        return response.IsSuccessStatusCode ? null : await ReadErrorAsync(response);
    }

    public async Task<string?> ForgotPasswordAsync(string email)
    {
        var response = await http.PostAsJsonAsync("api/account/forgot-password", new { email });
        return response.IsSuccessStatusCode ? null : await ReadErrorAsync(response);
    }

    public async Task<string?> ResetPasswordAsync(string email, string token, string newPassword, string confirmNewPassword)
    {
        var response = await http.PostAsJsonAsync("api/account/reset-password",
            new { email, token, newPassword, confirmNewPassword });
        return response.IsSuccessStatusCode ? null : await ReadErrorAsync(response);
    }

    public async Task<string?> ConfirmEmailAsync(string email, string token)
    {
        var response = await http.GetAsync(
            $"api/account/confirm-email?email={Uri.EscapeDataString(email)}&token={Uri.EscapeDataString(token)}");
        return response.IsSuccessStatusCode ? null : await ReadErrorAsync(response);
    }

    private static async Task<string> ReadErrorAsync(HttpResponseMessage response)
    {
        try
        {
            var doc = await response.Content.ReadFromJsonAsync<JsonElement>();
            if (doc.TryGetProperty("error", out var e))
                return e.GetString() ?? "Request failed.";
        }
        catch { /* body wasn't JSON — fall through to the generic message */ }

        return "Request failed.";
    }
}

// Extension to convert HttpResponseMessage Task to void Task
file static class Extensions
{
    public static async Task AsTask(this Task<HttpResponseMessage> task)
    {
        var response = await task;
        response.EnsureSuccessStatusCode();
    }
}
