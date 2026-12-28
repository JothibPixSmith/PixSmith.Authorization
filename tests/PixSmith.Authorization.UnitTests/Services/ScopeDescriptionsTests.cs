using PixSmith.Authorization.Infrastructure.OpenIddict;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.UnitTests.Services;

/// <summary>
/// CR-23 / ASVS 5.0 10.7.2: the consent page has to say what is being consented to, and for
/// how long. A list of raw scope strings is not that.
/// </summary>
public sealed class ScopeDescriptionsTests
{
    private static readonly TimeSpan ThirtyDays = TimeSpan.FromDays(30);

    private static ScopeDescription Describe(
        string scope, string? displayName = null, string? description = null,
        TimeSpan? lifetime = null) =>
        ScopeDescriptions.Describe(scope, displayName, description, lifetime ?? ThirtyDays);

    [Fact]
    public void The_standard_scopes_are_described_in_words()
    {
        var profile = Describe(Scopes.Profile);

        Assert.Equal(Scopes.Profile, profile.Scope);
        Assert.NotEqual(Scopes.Profile, profile.Title);
        Assert.False(string.IsNullOrWhiteSpace(profile.Detail));
    }

    /// <summary>
    /// offline_access reads as nothing at all and means "keep this access after I close the
    /// browser", which is the most consequential line on the page. Its lifetime is quoted from
    /// the figure the server actually enforces, so the number the user is told and the number
    /// in force cannot drift apart.
    /// </summary>
    [Fact]
    public void Offline_access_states_its_lifetime_in_days()
    {
        var offline = Describe(Scopes.OfflineAccess);

        Assert.DoesNotContain(Scopes.OfflineAccess, offline.Title);
        Assert.Contains("30 days", offline.Detail);
    }

    [Fact]
    public void Offline_access_states_a_short_lifetime_in_hours()
    {
        var offline = Describe(Scopes.OfflineAccess, lifetime: TimeSpan.FromHours(6));

        Assert.Contains("6 hours", offline.Detail);
        Assert.DoesNotContain("0 days", offline.Detail);
    }

    /// <summary>
    /// A registered scope's own wording wins: whoever registered an application's scope knows
    /// what it means better than a table in the server does. The one exception is
    /// offline_access, whose lifetime nobody registering a scope can state.
    /// </summary>
    [Fact]
    public void A_registered_scopes_own_wording_wins()
    {
        var described = Describe("invoices:read", "See your invoices", "Read-only.");

        Assert.Equal("See your invoices", described.Title);
        Assert.Equal("Read-only.", described.Detail);
    }

    [Fact]
    public void Offline_access_keeps_its_own_wording_even_if_registered()
    {
        var described = Describe(Scopes.OfflineAccess, "Offline", "Something else");

        Assert.NotEqual("Offline", described.Title);
        Assert.Contains("30 days", described.Detail);
    }

    /// <summary>
    /// A scope the page cannot describe is still shown, with its raw value as the title: a
    /// scope the user cannot see is a scope they cannot withhold.
    /// </summary>
    [Fact]
    public void An_unknown_scope_falls_back_to_its_raw_value()
    {
        var described = Describe("some:unregistered:scope");

        Assert.Equal("some:unregistered:scope", described.Scope);
        Assert.Equal("some:unregistered:scope", described.Title);
    }

    [Fact]
    public void The_raw_value_is_always_carried_through()
    {
        foreach (var scope in new[]
                 { Scopes.OpenId, Scopes.Email, Scopes.OfflineAccess, "api", "admin", "x" })
        {
            Assert.Equal(scope, Describe(scope).Scope);
        }
    }
}
