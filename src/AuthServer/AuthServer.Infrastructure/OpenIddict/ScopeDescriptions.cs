using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.Infrastructure.OpenIddict;

/// <summary>One line on the consent page: what the application is asking for.</summary>
/// <param name="Scope">The raw scope value, shown in small print so the record is exact.</param>
/// <param name="Title">What it means, in words the user did not have to learn.</param>
/// <param name="Detail">The consequence, where it is not obvious from the title.</param>
public sealed record ScopeDescription(string Scope, string Title, string? Detail);

/// <summary>
/// ASVS 5.0 10.7.2: a consent prompt must present "sufficient and clear information about what
/// is being consented to… the nature of the requested authorizations".
///
/// <para>
/// A list of raw scope strings is not that. <c>offline_access</c> in particular reads as
/// nothing at all and means "keep access after I close the browser", which is the single most
/// consequential thing on the page — so it gets its lifetime spelled out in days by the
/// caller.
/// </para>
///
/// <para>
/// A scope registered through the admin API carries its own <c>DisplayName</c> and
/// <c>Description</c>, and those win: whoever registered an application's scope knows what it
/// means better than a table in here does. This only supplies the wording for the standard
/// OIDC scopes and the two the server seeds, plus a last-resort fallback so an unregistered
/// scope is still shown rather than silently omitted — a scope the user cannot see is a scope
/// they cannot withhold.
/// </para>
/// </summary>
public static class ScopeDescriptions
{
    private static readonly Dictionary<string, (string Title, string? Detail)> Known = new(StringComparer.Ordinal)
    {
        [Scopes.OpenId] = ("Confirm who you are", "Your user identifier is shared with the application."),
        [Scopes.Profile] = ("Your basic profile", "Name and other profile details you have filled in."),
        [Scopes.Email] = ("Your email address", "Including whether it has been confirmed."),
        [Scopes.Roles] = ("Your roles", "What you are allowed to do, in this company and on this server."),
        [Scopes.Phone] = ("Your phone number", null),
        [Scopes.Address] = ("Your postal address", null),
        ["api"] = ("Use the API on your behalf", "Read and change data you have access to."),
        ["admin"] = ("Administer this authorization server",
            "Manage users, applications and companies. Only an administrator can grant this."),
    };

    /// <summary>
    /// <paramref name="refreshLifetime"/> is the absolute cap on a chain of refresh tokens
    /// (<c>RefreshTokens:AbsoluteLifetimeSeconds</c>), quoted so the page states how long
    /// "stay signed in" lasts rather than implying forever. 10.7.2 asks for "the lifetime of
    /// these authorizations" and this is the only scope whose lifetime the user can act on.
    /// </summary>
    public static ScopeDescription Describe(
        string scope, string? displayName, string? description, TimeSpan refreshLifetime)
    {
        if (string.Equals(scope, Scopes.OfflineAccess, StringComparison.Ordinal))
        {
            var days = (int)Math.Round(refreshLifetime.TotalDays);
            var lasts = days >= 2
                ? $"for up to {days} days"
                : $"for up to {Math.Max(1, (int)Math.Round(refreshLifetime.TotalHours))} hours";

            return new ScopeDescription(
                scope,
                "Stay signed in when you are not here",
                $"The application can keep using this access without you, {lasts} from now, "
                + "until you sign out everywhere or an administrator revokes it.");
        }

        // A registered scope's own wording wins over the table.
        if (!string.IsNullOrWhiteSpace(displayName))
            return new ScopeDescription(scope, displayName.Trim(), description?.Trim());

        if (Known.TryGetValue(scope, out var known))
            return new ScopeDescription(scope, known.Title, known.Detail);

        return new ScopeDescription(scope, scope, description?.Trim());
    }
}
