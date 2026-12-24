using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc.Testing;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.IntegrationTests.Controllers;

/// <summary>
/// CR-25: the user can see what they have authorized, narrow it, and take it back, through the
/// authorization server itself (ASVS 5.0 10.7.3, 10.4.9).
///
/// <para>
/// Consent was already being stored and there was no way to look at it; the only revocation on
/// offer was all-or-nothing through "sign out everywhere". These drive the real page over HTTP
/// — sign in with a cookie, read the list, post the forms — because the authorization checks
/// that matter (a client id filtered through the signed-in user's own grants, an unknown
/// client answered identically to a successful one) live in the gap between the form and the
/// service.
/// </para>
/// </summary>
public sealed class ConnectedAppsTests : IAsyncLifetime
{
    private SecurityWebApplicationFactory _factory = null!;

    public Task InitializeAsync()
    {
        _factory = new SecurityWebApplicationFactory();
        return Task.CompletedTask;
    }

    public Task DisposeAsync()
    {
        _factory.Dispose();
        return Task.CompletedTask;
    }

    // ── Plumbing ──────────────────────────────────────────────────────────────

    private const string AppsPath = "/Account/Apps";

    /// <summary>
    /// A client the user can consent to, in a company that subscribes to it. Returns the
    /// user's email.
    /// </summary>
    private async Task<string> ArrangeAsync(
        string clientId, string consentType = ConsentTypes.Explicit)
    {
        var created = await _factory.CreateOidcAppAsync(
            clientId, ["authorization_code", "refresh_token"],
            ["openid", "offline_access", "api"], consentType: consentType);
        Assert.True(created.Succeeded, created.Error);

        await _factory.EnsureRedirectUriAsync(clientId);

        var tenantId = await _factory.CreateTenantAsync($"{clientId} Ltd");
        var userId = await _factory.CreateUserAsync(clientId.Replace('-', '.'));
        await _factory.AddMemberAsync(tenantId, userId, ["Member"]);
        await _factory.SubscribeAsync(tenantId, clientId);

        return $"{clientId.Replace('-', '.')}@test.local";
    }

    private HttpClient Anonymous() => _factory.CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost/"),
        AllowAutoRedirect = false,
    });

    private static string Antiforgery(string html) => Regex.Match(
        html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;

    private async Task<string> ReadAppsAsync(HttpClient browser)
    {
        var page = await browser.GetAsync(AppsPath);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);

        return await page.Content.ReadAsStringAsync();
    }

    /// <summary>
    /// Posts one of the page's two forms the way a browser would, carrying the antiforgery
    /// token the page itself was served with.
    /// </summary>
    private static async Task<HttpResponseMessage> PostAsync(
        HttpClient browser, string html, string path,
        string clientId, params string[] scopes)
    {
        var fields = new List<KeyValuePair<string, string>>
        {
            new("__RequestVerificationToken", Antiforgery(html)),
            new("client_id", clientId),
        };

        fields.AddRange(scopes.Select(scope => new KeyValuePair<string, string>("scope", scope)));

        return await browser.PostAsync(path, new FormUrlEncodedContent(fields));
    }

    /// <summary>Redeems a refresh token, returning the OAuth error if it was refused.</summary>
    private async Task<string?> RefreshAsync(string clientId, string refreshToken)
    {
        var response = await Anonymous().PostAsync("/connect/token", new FormUrlEncodedContent(
        [
            new KeyValuePair<string, string>("grant_type", "refresh_token"),
            new("client_id", clientId),
            new("refresh_token", refreshToken),
        ]));

        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        return response.IsSuccessStatusCode
            ? null
            : body.TryGetProperty("error", out var error) ? error.GetString() : "unknown";
    }

    // ── Review (10.7.3) ───────────────────────────────────────────────────────

    /// <summary>
    /// The page names the client, words its scopes the way the consent page did, and carries
    /// the hidden <c>client_id</c> the revoke form posts back.
    /// </summary>
    [Fact]
    public async Task A_consented_client_appears_with_its_client_id_and_a_revoke_form()
    {
        var email = await ArrangeAsync("apps-review");
        await _factory.GetUserTokensAsync("apps-review", email, "openid api offline_access");

        var browser = await _factory.SignInBrowserAsync(email);
        var html = await ReadAppsAsync(browser);

        Assert.Contains("apps-review", html);
        Assert.Contains("name=\"client_id\" value=\"apps-review\"", html);

        // The consent page's own wording, not the raw scope string on its own: a user cannot
        // withhold what they cannot read. "API Access" is the seeded scope's registered
        // DisplayName, which beats the built-in table — same rule as ConsentBindingTests.
        Assert.Contains("API Access", html);
        Assert.Contains("Stay signed in when you are not here", html);

        // 10.4.9: the refresh token is the credential that outlives the browser, so it is
        // named rather than left for the user to infer.
        Assert.Contains("while you are away", html);
    }

    /// <summary>
    /// The case that makes the ad-hoc half of the listing load-bearing. A <c>systematic</c>
    /// client stores no permanent authorization — it asks every time, by design — so a page
    /// built from permanent grants alone would show nothing at all while the client sat on a
    /// 30-day refresh token.
    /// </summary>
    [Fact]
    public async Task A_client_that_stores_no_consent_is_still_listed_while_it_holds_a_refresh_token()
    {
        var email = await ArrangeAsync("apps-adhoc", ConsentTypes.Systematic);
        var tokens = await _factory.GetUserTokensAsync(
            "apps-adhoc", email, "openid offline_access");
        Assert.NotNull(tokens.RefreshToken);

        var browser = await _factory.SignInBrowserAsync(email);
        var html = await ReadAppsAsync(browser);

        Assert.Contains("apps-adhoc", html);
        Assert.Contains("while you are away", html);

        // Nothing stored to rewrite, so no per-scope form — the page says how to narrow it
        // instead of offering a control that would silently do nothing.
        Assert.Contains("there is nothing stored to edit", html);
    }

    [Fact]
    public async Task The_page_is_refused_to_a_browser_that_is_not_signed_in()
    {
        var response = await Anonymous().GetAsync(AppsPath);

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Contains("/Account/Login", response.Headers.Location!.OriginalString);
    }

    /// <summary>
    /// The attribute on the controller has to spell the scheme out as a literal, because an
    /// attribute argument cannot be a static readonly field. If Identity ever renames it the
    /// literal keeps compiling and the page starts authenticating against nothing.
    /// </summary>
    [Fact]
    public void The_cookie_scheme_the_page_names_is_the_one_Identity_uses() =>
        Assert.Equal(
            API.Controllers.ConnectedAppsController.CookieScheme,
            Microsoft.AspNetCore.Identity.IdentityConstants.ApplicationScheme);

    // ── Revocation (10.4.9) ───────────────────────────────────────────────────

    /// <summary>
    /// The whole point: after revoking, the refresh token the application was holding stops
    /// being redeemable and the row is gone from the page.
    /// </summary>
    [Fact]
    public async Task Revoking_kills_the_refresh_token_and_clears_the_row()
    {
        var email = await ArrangeAsync("apps-revoke");
        var tokens = await _factory.GetUserTokensAsync(
            "apps-revoke", email, "openid api offline_access");
        Assert.NotNull(tokens.RefreshToken);

        // It works before, so the refusal afterwards is the revocation and not the fixture.
        Assert.Null(await RefreshAsync("apps-revoke", tokens.RefreshToken!));

        var browser = await _factory.SignInBrowserAsync(email);
        var html = await ReadAppsAsync(browser);

        var posted = await PostAsync(browser, html, "/Account/Apps/Revoke", "apps-revoke");
        Assert.Equal(HttpStatusCode.Found, posted.StatusCode);

        Assert.Equal("invalid_grant", await RefreshAsync("apps-revoke", tokens.RefreshToken!));

        var after = await ReadAppsAsync(browser);
        Assert.DoesNotContain("name=\"client_id\" value=\"apps-revoke\"", after);
    }

    /// <summary>
    /// An unknown client is answered exactly as a successful revoke is, and changes nothing.
    /// Anything else would make the page a probe for which client identifiers are registered.
    /// </summary>
    [Fact]
    public async Task An_unknown_client_is_answered_the_same_and_changes_nothing()
    {
        var email = await ArrangeAsync("apps-unknown");
        await _factory.GetUserTokensAsync("apps-unknown", email, "openid api");

        var browser = await _factory.SignInBrowserAsync(email);
        var html = await ReadAppsAsync(browser);

        var posted = await PostAsync(
            browser, html, "/Account/Apps/Revoke", "no-such-client-anywhere");

        Assert.Equal(HttpStatusCode.Found, posted.StatusCode);
        Assert.Equal(AppsPath, posted.Headers.Location!.OriginalString);

        // The user's real grant is untouched.
        Assert.Contains("name=\"client_id\" value=\"apps-unknown\"", await ReadAppsAsync(browser));
    }

    /// <summary>
    /// The authorization check, stated as the attack it refuses: the client id in the form is
    /// a filter over the <em>signed-in</em> user's authorizations, so posting it from another
    /// session revokes that session's own grant and nothing of anybody else's.
    /// </summary>
    [Fact]
    public async Task One_users_revoke_leaves_another_users_grant_for_the_same_client_alone()
    {
        var mine = await ArrangeAsync("apps-shared");

        var tenantId = await _factory.CreateTenantAsync("apps-shared Two Ltd");
        var otherId = await _factory.CreateUserAsync("apps.shared.other");
        await _factory.AddMemberAsync(tenantId, otherId, ["Member"]);
        await _factory.SubscribeAsync(tenantId, "apps-shared");
        const string theirs = "apps.shared.other@test.local";

        await _factory.GetUserTokensAsync("apps-shared", mine, "openid api offline_access");
        var theirTokens = await _factory.GetUserTokensAsync(
            "apps-shared", theirs, "openid api offline_access");
        Assert.NotNull(theirTokens.RefreshToken);

        var browser = await _factory.SignInBrowserAsync(mine);
        var html = await ReadAppsAsync(browser);
        await PostAsync(browser, html, "/Account/Apps/Revoke", "apps-shared");

        // Mine is gone; theirs still redeems.
        Assert.DoesNotContain(
            "name=\"client_id\" value=\"apps-shared\"", await ReadAppsAsync(browser));
        Assert.Null(await RefreshAsync("apps-shared", theirTokens.RefreshToken!));
    }

    /// <summary>
    /// Antiforgery is required: without it any site could navigate a signed-in user's browser
    /// into revoking their own applications.
    /// </summary>
    [Fact]
    public async Task A_revoke_without_an_antiforgery_token_is_refused()
    {
        var email = await ArrangeAsync("apps-csrf");
        var tokens = await _factory.GetUserTokensAsync(
            "apps-csrf", email, "openid offline_access");

        var browser = await _factory.SignInBrowserAsync(email);
        await ReadAppsAsync(browser);

        var posted = await browser.PostAsync("/Account/Apps/Revoke", new FormUrlEncodedContent(
            [new KeyValuePair<string, string>("client_id", "apps-csrf")]));

        Assert.Equal(HttpStatusCode.BadRequest, posted.StatusCode);
        Assert.Null(await RefreshAsync("apps-csrf", tokens.RefreshToken!));
    }

    // ── Modification (10.7.3) ─────────────────────────────────────────────────

    /// <summary>
    /// Removing a scope has to take the wider refresh token with it. Leaving it alive would
    /// make the narrowing a label change: the application would go on exchanging it for access
    /// tokens carrying the scope the user just removed.
    /// </summary>
    [Fact]
    public async Task Narrowing_drops_the_scope_and_withdraws_the_wider_refresh_token()
    {
        var email = await ArrangeAsync("apps-narrow");
        var tokens = await _factory.GetUserTokensAsync(
            "apps-narrow", email, "openid api offline_access");
        Assert.NotNull(tokens.RefreshToken);

        var browser = await _factory.SignInBrowserAsync(email);
        var html = await ReadAppsAsync(browser);
        Assert.Contains("API Access", html);

        // Keep offline_access, drop api. openid is not submitted and is kept regardless.
        var posted = await PostAsync(
            browser, html, "/Account/Apps/Update", "apps-narrow", "offline_access");
        Assert.Equal(HttpStatusCode.Found, posted.StatusCode);

        var after = await ReadAppsAsync(browser);
        Assert.Contains("name=\"client_id\" value=\"apps-narrow\"", after);
        Assert.DoesNotContain("API Access", after);
        Assert.Contains("Stay signed in when you are not here", after);

        Assert.Equal("invalid_grant", await RefreshAsync("apps-narrow", tokens.RefreshToken!));
    }

    /// <summary>
    /// The submitted list can only narrow. A hand-edited form naming a scope the user never
    /// consented to is not a grant of it — the list is intersected with what was actually
    /// stored, so there is nothing for it to add.
    /// </summary>
    [Fact]
    public async Task A_scope_the_user_never_granted_cannot_be_added_through_the_form()
    {
        var email = await ArrangeAsync("apps-widen");
        await _factory.GetUserTokensAsync("apps-widen", email, "openid");

        var browser = await _factory.SignInBrowserAsync(email);
        var html = await ReadAppsAsync(browser);
        Assert.DoesNotContain("API Access", html);

        var posted = await PostAsync(
            browser, html, "/Account/Apps/Update", "apps-widen", "api", "offline_access");
        Assert.Equal(HttpStatusCode.Found, posted.StatusCode);

        var after = await ReadAppsAsync(browser);
        Assert.DoesNotContain("API Access", after);
        Assert.DoesNotContain("Stay signed in when you are not here", after);
        Assert.Contains("name=\"client_id\" value=\"apps-widen\"", after);
    }
}
