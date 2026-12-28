using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.IntegrationTests.Controllers;

/// <summary>
/// CR-23 / ASVS 5.0 10.4.12: "for a given client, the authorization server only allows the
/// <c>response_mode</c> value that this client needs to use".
///
/// <para>
/// OpenIddict has no per-client response-mode permission, so the allowlist lives in the
/// application's <c>Properties</c> and is enforced by an authorization-request event handler.
/// These tests are the only thing that says the handler is actually registered and ordered
/// late enough to see a resolved client.
/// </para>
/// </summary>
public sealed class ResponseModeTests : IAsyncLifetime
{
    private SecurityWebApplicationFactory _factory = null!;
    private HttpClient _client = null!;

    public Task InitializeAsync()
    {
        _factory = new SecurityWebApplicationFactory();
        _client = _factory.CreateApiClient();
        return Task.CompletedTask;
    }

    public Task DisposeAsync()
    {
        _client.Dispose();
        _factory.Dispose();
        return Task.CompletedTask;
    }

    // ── Plumbing ──────────────────────────────────────────────────────────────

    private async Task<string> ArrangeAsync(string clientId, List<string>? responseModes)
    {
        var created = await _factory.CreateOidcAppAsync(
            clientId, ["authorization_code"], ["openid"],
            // implicit consent: these tests are about the response mode, and a consent page
            // standing in front of every one of them would hide which control refused what.
            consentType: ConsentTypes.Implicit, responseModes: responseModes);
        Assert.True(created.Succeeded, created.Error);

        await _factory.EnsureRedirectUriAsync(clientId);

        var tenantId = await _factory.CreateTenantAsync($"{clientId} Ltd");
        var userId = await _factory.CreateUserAsync(clientId.Replace('-', '.'));
        await _factory.AddMemberAsync(tenantId, userId, ["Member"]);
        await _factory.SubscribeAsync(tenantId, clientId);

        return $"{clientId.Replace('-', '.')}@test.local";
    }

    private static string AuthorizeUrl(string clientId, string challenge, string? responseMode)
        => $"/connect/authorize?client_id={Uri.EscapeDataString(clientId)}"
        + "&response_type=code"
        + $"&redirect_uri={Uri.EscapeDataString($"{SecurityWebApplicationFactory.RedirectBase}/{clientId}")}"
        + "&scope=openid"
        + $"&code_challenge={challenge}&code_challenge_method=S256&state=st-rm"
        + (responseMode is null ? "" : $"&response_mode={Uri.EscapeDataString(responseMode)}");

    private async Task<HttpResponseMessage> AuthorizeAsync(
        string clientId, string email, string? responseMode)
    {
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);
        return await browser.GetAsync(AuthorizeUrl(clientId, challenge, responseMode));
    }

    private static Dictionary<string, string> QueryParameters(Uri location) =>
        location.Query.TrimStart('?').Split('&')
            .Select(pair => pair.Split('=', 2))
            .Where(pair => pair.Length == 2)
            .ToDictionary(pair => pair[0], pair => Uri.UnescapeDataString(pair[1]));

    // ── The allowlist ─────────────────────────────────────────────────────────

    [Fact]
    public async Task The_permitted_mode_is_accepted()
    {
        var email = await ArrangeAsync("rm-query", [ResponseModes.Query]);

        var response = await AuthorizeAsync("rm-query", email, ResponseModes.Query);

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.True(QueryParameters(response.Headers.Location!).ContainsKey("code"));
    }

    /// <summary>
    /// The load-bearing case: <c>response_mode</c> is optional, and the default follows the
    /// response type. An allowlist comparing the raw parameter would let every request omitting
    /// it through unchecked — and most requests omit it, the Blazor client included.
    /// </summary>
    [Fact]
    public async Task Omitting_the_mode_is_checked_against_the_effective_default()
    {
        var email = await ArrangeAsync("rm-default", [ResponseModes.Query]);

        var allowed = await AuthorizeAsync("rm-default", email, responseMode: null);
        Assert.Equal(HttpStatusCode.Found, allowed.StatusCode);
        Assert.True(QueryParameters(allowed.Headers.Location!).ContainsKey("code"));

        // And the other way round: a client restricted to form_post cannot get a code by
        // simply not asking for a mode, because the effective mode is then query.
        var postOnly = await ArrangeAsync("rm-post-only", [ResponseModes.FormPost]);
        var refused = await AuthorizeAsync("rm-post-only", postOnly, responseMode: null);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains(Errors.InvalidRequest, await refused.Content.ReadAsStringAsync());
    }

    [Theory]
    [InlineData(ResponseModes.FormPost)]
    [InlineData(ResponseModes.Fragment)]
    public async Task A_mode_the_client_does_not_allow_is_refused(string mode)
    {
        var clientId = $"rm-refuse-{mode.Replace('_', '-')}";
        var email = await ArrangeAsync(clientId, [ResponseModes.Query]);

        var response = await AuthorizeAsync(clientId, email, mode);

        // 400 with the error in the body, not a redirect: OpenIddict answers a rejected
        // authorization *request* directly rather than sending the error to the client, the
        // same way it answers a scope the client holds no permission for.
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);

        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains(Errors.InvalidRequest, body);
        Assert.Contains(mode, body);
        Assert.Contains(ResponseModes.Query, body);   // what the client may use instead
    }

    /// <summary>
    /// The refusal must not travel through the mode being refused. A refused <c>form_post</c>
    /// answered by an auto-submitting form POST to the client would be the exact behaviour the
    /// client declared it does not use, delivered by the control that exists to prevent it.
    ///
    /// <para>
    /// It holds here because OpenIddict does not send a rejected authorization request's error
    /// to the client at all — so nothing is asserted about the mode, and everything about
    /// there being no delivery. That is stricter than the requirement and it is not this code's
    /// doing, which is why it is pinned: an OpenIddict version that started redirecting
    /// validation errors would pick the channel from the attacker-chosen <c>response_mode</c>,
    /// and this is what would notice.
    /// </para>
    /// </summary>
    [Fact]
    public async Task The_refusal_is_not_delivered_through_the_refused_mode()
    {
        var email = await ArrangeAsync("rm-channel", [ResponseModes.Query]);

        var response = await AuthorizeAsync("rm-channel", email, ResponseModes.FormPost);

        // No form POST to the client: a form_post response is a 200 carrying an
        // auto-submitting HTML form, and this is a 400 carrying an error document.
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);

        var body = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("<form", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(SecurityWebApplicationFactory.RedirectBase, body);
        Assert.Contains(Errors.InvalidRequest, body);
    }

    [Fact]
    public async Task A_client_that_allows_form_post_may_use_it()
    {
        var email = await ArrangeAsync("rm-formpost", [ResponseModes.Query, ResponseModes.FormPost]);

        var response = await AuthorizeAsync("rm-formpost", email, ResponseModes.FormPost);

        // form_post is answered with a self-submitting form carrying the code, not a redirect.
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("<form", body, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("name=\"code\"", body);
    }

    /// <summary>
    /// Omitting <c>responseModes</c> on create narrows to <c>query</c> rather than leaving the
    /// client unrestricted. Omission moves towards the control, never away from it — the
    /// opposite choice would mean every client registered without thinking about this gets
    /// every mode.
    /// </summary>
    [Fact]
    public async Task Omitting_the_allowlist_on_create_restricts_the_client_to_query()
    {
        var email = await ArrangeAsync("rm-unspecified", responseModes: null);

        var allowed = await AuthorizeAsync("rm-unspecified", email, ResponseModes.Query);
        Assert.Equal(HttpStatusCode.Found, allowed.StatusCode);
        Assert.True(QueryParameters(allowed.Headers.Location!).ContainsKey("code"));

        var refused = await AuthorizeAsync("rm-unspecified", email, ResponseModes.FormPost);
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains(Errors.InvalidRequest, await refused.Content.ReadAsStringAsync());
    }

    // ── The admin API ─────────────────────────────────────────────────────────

    private Task<string> AdminTokenAsync() =>
        _factory.GetUserTokenAsync(
            "blazor-client", SecurityWebApplicationFactory.AdminEmail,
            "openid profile email roles api admin");

    private async Task<JsonElement> ListAppsAsync()
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "/api/admin/oidc-apps");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", await AdminTokenAsync());

        var response = await _client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    private static JsonElement App(JsonElement list, string clientId) =>
        list.EnumerateArray().Single(
            app => app.GetProperty("clientId").GetString() == clientId);

    [Fact]
    public async Task Both_values_round_trip_through_the_admin_api()
    {
        var created = await _factory.CreateOidcAppAsync(
            "rm-roundtrip", ["authorization_code"], ["openid"],
            consentType: ConsentTypes.Systematic,
            responseModes: [ResponseModes.FormPost, ResponseModes.Query]);
        Assert.True(created.Succeeded, created.Error);

        var app = App(await ListAppsAsync(), "rm-roundtrip");

        Assert.Equal(ConsentTypes.Systematic, app.GetProperty("consentType").GetString());
        Assert.Equal(
            [ResponseModes.FormPost, ResponseModes.Query],
            app.GetProperty("responseModes").EnumerateArray()
                .Select(mode => mode.GetString()!).ToArray());
    }

    /// <summary>
    /// What an application registered before CR-23 reports. Consent falls back to the value the
    /// authorization endpoint will actually use, and the absent allowlist is reported as absent
    /// — which is "every mode", the one of the two readings a reader is likely to get wrong.
    /// </summary>
    [Fact]
    public async Task A_client_registered_without_either_value_reports_the_effective_state()
    {
        // RegisterClientAsync goes straight to the OpenIddict manager, which is how an
        // application with no allowlist comes to exist at all.
        await _factory.RegisterClientAsync(
            "rm-legacy", ["authorization_code"], ["openid"], consentType: "");

        var app = App(await ListAppsAsync(), "rm-legacy");

        Assert.Equal(ConsentTypes.Explicit, app.GetProperty("consentType").GetString());
        Assert.Equal(JsonValueKind.Null, app.GetProperty("responseModes").ValueKind);
    }

    [Fact]
    public async Task An_unknown_consent_type_is_refused_on_create()
    {
        var created = await _factory.CreateOidcAppAsync(
            "rm-bad-consent", ["authorization_code"], ["openid"], consentType: "implict");

        Assert.False(created.Succeeded);
        Assert.Contains("implict", created.Error);
        Assert.Null(await _factory.FindClientAsync("rm-bad-consent"));
    }

    [Fact]
    public async Task An_unsupported_response_mode_is_refused_on_create()
    {
        var created = await _factory.CreateOidcAppAsync(
            "rm-bad-mode", ["authorization_code"], ["openid"],
            responseModes: [ResponseModes.Query, "form_post.jwt"]);

        Assert.False(created.Succeeded);
        Assert.Contains("form_post.jwt", created.Error);
        Assert.Null(await _factory.FindClientAsync("rm-bad-mode"));
    }
}
