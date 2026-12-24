using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using PixSmith.Authorization.Infrastructure.OpenIddict;
using PixSmith.Authorization.Services.Interfaces;

namespace PixSmith.Authorization.Services;

/// <inheritdoc cref="IScopeNarrator"/>
public sealed class ScopeNarrator(
    IOpenIddictScopeManager scopes,
    IOptions<RefreshTokenOptions> refreshTokens) : IScopeNarrator
{
    /// <summary>
    /// OpenIddict's own default when <c>RefreshTokens:AbsoluteLifetimeSeconds</c> is unset
    /// (30 days), matching <c>RefreshTokenPolicy</c>. Quoted on the page, so it must not
    /// silently become zero.
    /// </summary>
    private const int DefaultAbsoluteLifetimeSeconds = 2_592_000;

    public async Task<IReadOnlyList<ScopeDescription>> DescribeAsync(
        IEnumerable<string> requested, CancellationToken ct = default)
    {
        var lifetime = TimeSpan.FromSeconds(
            refreshTokens.Value.AbsoluteLifetimeSeconds > 0
                ? refreshTokens.Value.AbsoluteLifetimeSeconds
                : DefaultAbsoluteLifetimeSeconds);

        var described = new List<ScopeDescription>();

        foreach (var scope in requested)
        {
            string? displayName = null, description = null;

            // offline_access and openid are not registered as scope entities, so this lookup
            // comes back empty for them and the table supplies the wording.
            if (await scopes.FindByNameAsync(scope, ct) is { } entity)
            {
                displayName = await scopes.GetDisplayNameAsync(entity, ct);
                description = await scopes.GetDescriptionAsync(entity, ct);
            }

            described.Add(ScopeDescriptions.Describe(scope, displayName, description, lifetime));
        }

        return described;
    }
}
