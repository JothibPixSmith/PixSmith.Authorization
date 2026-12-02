using System.Net.Http.Json;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using PixSmith.Authorization.API.Security;
using Xunit;

namespace PixSmith.Authorization.IntegrationTests.Security;

/// <summary>
/// CR-22: the access-token and authorization-code lifetimes must be configurable, so a check
/// that has to watch one expire does not have to wait an hour for it.
///
/// <para>
/// Two things are pinned here that a unit test could not reach. The first is that a configured
/// lifetime arrives in <c>expires_in</c> on the token response: that figure is what
/// <c>staging/start.sh</c> reads to decide whether the container it is talking to is the one
/// the setting was passed to, and a change that left the options right while reporting
/// something else would make that check meaningless. The second is that an expired
/// authorization code really is refused — the point of being able to shorten the lifetime at
/// all.
/// </para>
///
/// <para>
/// The defaults are asserted too, because they are the production values: nothing configures
/// these outside the staging stack, so "unset means OpenIddict's own hour and five minutes" is
/// the behaviour production depends on, and it would break silently.
/// </para>
/// </summary>
public sealed class TokenLifetimeTests
{
    private static SecurityWebApplicationFactory Factory(
        int? accessTokenSeconds = null, int? authorizationCodeSeconds = null)
    {
        var settings = new Dictionary<string, string?>();

        if (accessTokenSeconds is not null)
        {
            settings[$"{TokenLifetimes.SectionName}:AccessTokenSeconds"] =
                accessTokenSeconds.Value.ToString();
        }

        if (authorizationCodeSeconds is not null)
        {
            settings[$"{TokenLifetimes.SectionName}:AuthorizationCodeSeconds"] =
                authorizationCodeSeconds.Value.ToString();
        }

        return new SecurityWebApplicationFactory(settings);
    }

    private static OpenIddictServerOptions ServerOptions(SecurityWebApplicationFactory factory) =>
        factory.Services.GetRequiredService<IOptions<OpenIddictServerOptions>>().Value;

    [Fact]
    public void Unconfigured_lifetimes_are_OpenIddicts_own()
    {
        using var factory = Factory();

        var options = ServerOptions(factory);

        // The production values, by way of configuring nothing. If OpenIddict ever changes
        // these the server's behaviour changes with it, which is worth finding out here.
        Assert.Equal(TimeSpan.FromHours(1), options.AccessTokenLifetime);
        Assert.Equal(TimeSpan.FromMinutes(5), options.AuthorizationCodeLifetime);
    }

    [Fact]
    public void Configured_lifetimes_reach_the_server_options()
    {
        using var factory = Factory(accessTokenSeconds: 20, authorizationCodeSeconds: 15);

        var options = ServerOptions(factory);

        Assert.Equal(TimeSpan.FromSeconds(20), options.AccessTokenLifetime);
        Assert.Equal(TimeSpan.FromSeconds(15), options.AuthorizationCodeLifetime);
    }

    [Fact]
    public void Configuring_one_lifetime_leaves_the_other_at_its_default()
    {
        using var factory = Factory(accessTokenSeconds: 20);

        var options = ServerOptions(factory);

        Assert.Equal(TimeSpan.FromSeconds(20), options.AccessTokenLifetime);
        Assert.Equal(TimeSpan.FromMinutes(5), options.AuthorizationCodeLifetime);
    }

    /// <summary>
    /// What <c>staging/start.sh</c>'s post-start check reads. A client-credentials grant is
    /// used because it needs no browser, which is also why the script can ask for one.
    /// </summary>
    [Fact]
    public async Task Expires_in_reports_the_configured_access_token_lifetime()
    {
        using var factory = Factory(accessTokenSeconds: 20);

        var response = await factory.CreateApiClient().PostAsync("/connect/token",
            new FormUrlEncodedContent(
            [
                new KeyValuePair<string, string>("grant_type", "client_credentials"),
                new("client_id", "m2m-client"),
                new("client_secret", TestSecrets.M2MClientSecret),
            ]));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await response.Content.ReadFromJsonAsync<JsonElement>();
        var expiresIn = body.GetProperty("expires_in").GetInt32();

        // OpenIddict computes expires_in from the stamped exp against the clock, so a second
        // may have passed. It must never exceed the configured lifetime, and must be nowhere
        // near the hour the default would give.
        Assert.InRange(expiresIn, 18, 20);
    }

    /// <summary>
    /// A tenant, a member and a subscription: an authorization-code flow reaches the token
    /// endpoint only for a user who may use the client, so the tenancy has to exist before the
    /// code lifetime can be the thing under test.
    /// </summary>
    private static async Task<string> TenantUserAsync(
        SecurityWebApplicationFactory factory, string userName)
    {
        await factory.RegisterClientAsync("lifetime-app", ["authorization_code"], ["openid", "api"]);
        var tenantId = await factory.CreateTenantAsync("Lifetime Ltd");
        var userId = await factory.CreateUserAsync(userName);
        await factory.AddMemberAsync(tenantId, userId, ["Member"]);
        await factory.SubscribeAsync(tenantId, "lifetime-app");

        return $"{userName}@test.local";
    }

    [Fact]
    public async Task An_expired_authorization_code_is_refused()
    {
        // One second, which the server allows and the staging script does not: the script's
        // floor exists so a human-driven flow does not expire mid-request, and nothing here
        // is human-driven.
        using var factory = Factory(authorizationCodeSeconds: 1);
        var email = await TenantUserAsync(factory, "codeexpiry");

        var exchange = await factory.RedeemCodeAfterAsync(
            "lifetime-app", email, "openid api", delay: TimeSpan.FromSeconds(2.5));

        Assert.NotEqual(HttpStatusCode.OK, exchange.Status);
        Assert.Equal("invalid_grant", exchange.Error);
    }

    [Fact]
    public async Task A_code_redeemed_inside_its_lifetime_still_works()
    {
        // The control for the test above: with the same short lifetime and no wait, the
        // exchange must succeed — otherwise "refused" would prove nothing about expiry.
        using var factory = Factory(authorizationCodeSeconds: 1);
        var email = await TenantUserAsync(factory, "codefresh");

        var exchange = await factory.RedeemCodeAfterAsync(
            "lifetime-app", email, "openid api", delay: TimeSpan.Zero);

        Assert.Equal(HttpStatusCode.OK, exchange.Status);
    }

    // ── Values the server refuses to start on ────────────────────────────────
    // Both directions are silent failures if they are accepted instead. A zero or negative
    // lifetime reads as "unset" to whoever wrote it, while OpenIddict reads a null lifetime as
    // "never expires" — the opposite. And a value over the ceiling is the same knob being used
    // to lengthen a lifetime, which is a change of security posture rather than a test setting.

    [Theory]
    [InlineData("AccessTokenSeconds", "0")]
    [InlineData("AccessTokenSeconds", "-30")]
    [InlineData("AccessTokenSeconds", "soon")]
    [InlineData("AccessTokenSeconds", "86401")]      // over the 24h ceiling
    [InlineData("AuthorizationCodeSeconds", "0")]
    [InlineData("AuthorizationCodeSeconds", "-15")]
    [InlineData("AuthorizationCodeSeconds", "later")]
    [InlineData("AuthorizationCodeSeconds", "601")]  // over RFC 6749's 10 minutes
    public void A_bad_lifetime_fails_startup(string key, string value)
    {
        using var factory = new SecurityWebApplicationFactory(new Dictionary<string, string?>
        {
            [$"{TokenLifetimes.SectionName}:{key}"] = value,
        });

        // Resolving anything builds the host, which is where the refusal happens — the server
        // must not start and then issue tokens on a lifetime nobody asked for.
        var error = Assert.Throws<InvalidOperationException>(() => _ = factory.Services);

        Assert.Contains($"{TokenLifetimes.SectionName}:{key}", error.Message);
    }

    [Fact]
    public void The_ceilings_are_the_documented_ones()
    {
        // Named so a change to either has to be deliberate: the access-token ceiling is the
        // window in which a stolen token cannot be revoked, and the code ceiling is RFC 6749
        // §4.1.2's maximum.
        Assert.Equal(86_400, TokenLifetimes.AccessTokenMaxSeconds);
        Assert.Equal(600, TokenLifetimes.AuthorizationCodeMaxSeconds);
    }
}
