using System.Net;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.IntegrationTests.Controllers;

/// <summary>
/// CR-23 / ASVS 5.0 10.7.1, 10.7.2: the user consents, and the page they consent on says what
/// they are agreeing to.
///
/// <para>
/// Before this, <c>/connect/authorize</c> checked the session and the company and redirected
/// with a code — every client, every time, nobody asked. These tests drive the authorization
/// request themselves rather than through the factory's flow helper, because the helper clicks
/// Allow for them and the page is the thing under test.
/// </para>
/// </summary>
public sealed class ConsentTests : IAsyncLifetime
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

    /// <summary>
    /// A client, a company that subscribes to it, and a member of that company. The tenancy
    /// check runs before consent, so without all three the request is refused before the
    /// consent code is reached and the test would pass for the wrong reason.
    /// </summary>
    private async Task<string> ArrangeAsync(
        string clientId, string consentType, string[]? scopes = null)
    {
        var created = await _factory.CreateOidcAppAsync(
            clientId, ["authorization_code", "refresh_token"],
            scopes ?? ["openid", "offline_access"], consentType: consentType);
        Assert.True(created.Succeeded, created.Error);

        await _factory.EnsureRedirectUriAsync(clientId);

        var tenantId = await _factory.CreateTenantAsync($"{clientId} Ltd");
        var userId = await _factory.CreateUserAsync(clientId.Replace('-', '.'));
        await _factory.AddMemberAsync(tenantId, userId, ["Member"]);
        await _factory.SubscribeAsync(tenantId, clientId);

        return $"{clientId.Replace('-', '.')}@test.local";
    }

    private static string AuthorizeUrl(
        string clientId, string challenge, string scope = "openid offline_access",
        string? prompt = null) =>
        $"/connect/authorize?client_id={Uri.EscapeDataString(clientId)}"
        + "&response_type=code"
        + $"&redirect_uri={Uri.EscapeDataString($"{SecurityWebApplicationFactory.RedirectBase}/{clientId}")}"
        + $"&scope={Uri.EscapeDataString(scope)}"
        + $"&code_challenge={challenge}&code_challenge_method=S256&state=st-1"
        + (prompt is null ? "" : $"&prompt={Uri.EscapeDataString(prompt)}");

    private static Dictionary<string, string> RedirectParameters(HttpResponseMessage response)
    {
        var location = response.Headers.Location
            ?? throw new InvalidOperationException(
                $"expected a redirect, got {(int)response.StatusCode}");

        return location.Query.TrimStart('?').Split('&')
            .Select(pair => pair.Split('=', 2))
            .Where(pair => pair.Length == 2)
            .ToDictionary(pair => pair[0], pair => Uri.UnescapeDataString(pair[1]));
    }

    // ── explicit: ask once, then remember ─────────────────────────────────────

    [Fact]
    public async Task An_explicit_client_asks_once_and_then_remembers()
    {
        var email = await ArrangeAsync("consent-explicit", ConsentTypes.Explicit);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        // First request: a page, not a redirect.
        var first = await browser.GetAsync(AuthorizeUrl("consent-explicit", challenge));
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Contains("Allow access?", await first.Content.ReadAsStringAsync());

        var accepted = await SecurityWebApplicationFactory.SubmitConsentAsync(
            browser, first, accept: true);

        Assert.Equal(HttpStatusCode.Found, accepted.StatusCode);
        Assert.True(RedirectParameters(accepted).ContainsKey("code"));

        // Second request, same user, same client, same scopes: no page this time. This is the
        // half that makes the control usable rather than a dialog on every sign-in.
        var second = await browser.GetAsync(AuthorizeUrl("consent-explicit", challenge));
        Assert.Equal(HttpStatusCode.Found, second.StatusCode);
        Assert.True(RedirectParameters(second).ContainsKey("code"));
    }

    /// <summary>
    /// A stored consent covers the scopes it was granted for. Asking for one more is a new
    /// question, so it gets asked — otherwise "ask once" would mean "ask once, then take
    /// whatever you like".
    /// </summary>
    [Fact]
    public async Task A_wider_scope_request_is_asked_again()
    {
        var email = await ArrangeAsync(
            "consent-widening", ConsentTypes.Explicit, ["openid", "offline_access", "api"]);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var first = await browser.GetAsync(
            AuthorizeUrl("consent-widening", challenge, scope: "openid"));
        var accepted = await SecurityWebApplicationFactory.SubmitConsentAsync(
            browser, first, accept: true);
        Assert.Equal(HttpStatusCode.Found, accepted.StatusCode);

        var wider = await browser.GetAsync(
            AuthorizeUrl("consent-widening", challenge, scope: "openid api"));

        Assert.Equal(HttpStatusCode.OK, wider.StatusCode);
        Assert.Contains("Allow access?", await wider.Content.ReadAsStringAsync());
    }

    // ── prompt ────────────────────────────────────────────────────────────────

    [Fact]
    public async Task Prompt_consent_asks_again_even_when_consent_is_stored()
    {
        var email = await ArrangeAsync("consent-reask", ConsentTypes.Explicit);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var first = await browser.GetAsync(AuthorizeUrl("consent-reask", challenge));
        await SecurityWebApplicationFactory.SubmitConsentAsync(browser, first, accept: true);

        // Without prompt=consent this would redirect; the parameter is what makes it a page.
        var again = await browser.GetAsync(
            AuthorizeUrl("consent-reask", challenge, prompt: "consent"));

        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
    }

    /// <summary>
    /// prompt=none means "do not interact with the user" (OIDC Core §3.1.2.6). The one thing
    /// that may not happen is a page: a relying party doing a silent renewal in a hidden iframe
    /// would render the consent form invisibly and hang.
    /// </summary>
    [Fact]
    public async Task Prompt_none_is_refused_with_consent_required_not_a_page()
    {
        var email = await ArrangeAsync("consent-silent", ConsentTypes.Explicit);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var silent = await browser.GetAsync(
            AuthorizeUrl("consent-silent", challenge, prompt: "none"));

        Assert.Equal(HttpStatusCode.Found, silent.StatusCode);
        var parameters = RedirectParameters(silent);
        Assert.Equal(Errors.ConsentRequired, parameters["error"]);
        Assert.Equal("st-1", parameters["state"]);
        Assert.False(parameters.ContainsKey("code"));
    }

    [Fact]
    public async Task Prompt_none_succeeds_once_consent_is_stored()
    {
        var email = await ArrangeAsync("consent-silent-ok", ConsentTypes.Explicit);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var first = await browser.GetAsync(AuthorizeUrl("consent-silent-ok", challenge));
        await SecurityWebApplicationFactory.SubmitConsentAsync(browser, first, accept: true);

        var silent = await browser.GetAsync(
            AuthorizeUrl("consent-silent-ok", challenge, prompt: "none"));

        Assert.Equal(HttpStatusCode.Found, silent.StatusCode);
        Assert.True(RedirectParameters(silent).ContainsKey("code"));
    }

    // ── Denial ────────────────────────────────────────────────────────────────

    /// <summary>
    /// A denial is an answer. The client is told, with its own state attached, so it can say
    /// the user declined instead of waiting on a redirect that never comes.
    /// </summary>
    [Fact]
    public async Task Denying_returns_access_denied_with_the_state_and_no_code()
    {
        var email = await ArrangeAsync("consent-denied", ConsentTypes.Explicit);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var page = await browser.GetAsync(AuthorizeUrl("consent-denied", challenge));
        var denied = await SecurityWebApplicationFactory.SubmitConsentAsync(
            browser, page, accept: false);

        Assert.Equal(HttpStatusCode.Found, denied.StatusCode);
        var parameters = RedirectParameters(denied);
        Assert.Equal(Errors.AccessDenied, parameters["error"]);
        Assert.Equal("st-1", parameters["state"]);
        Assert.False(parameters.ContainsKey("code"));
    }

    /// <summary>
    /// A refusal must not be remembered as an acceptance. The obvious way to get this wrong is
    /// to store the authorization before reading which button was pressed.
    /// </summary>
    [Fact]
    public async Task Denying_stores_nothing_and_the_next_request_asks_again()
    {
        var email = await ArrangeAsync("consent-denied-twice", ConsentTypes.Explicit);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var page = await browser.GetAsync(AuthorizeUrl("consent-denied-twice", challenge));
        await SecurityWebApplicationFactory.SubmitConsentAsync(browser, page, accept: false);

        var again = await browser.GetAsync(AuthorizeUrl("consent-denied-twice", challenge));
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
    }

    /// <summary>
    /// Anything other than "accept" is a refusal. A value nobody recognises must not be read
    /// as agreement — this decision is too consequential to infer.
    /// </summary>
    [Fact]
    public async Task An_unrecognised_answer_is_a_refusal()
    {
        var email = await ArrangeAsync("consent-garbage", ConsentTypes.Explicit);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var page = await browser.GetAsync(AuthorizeUrl("consent-garbage", challenge));
        var html = await page.Content.ReadAsStringAsync();

        var response = await browser.PostAsync("/connect/authorize",
            new FormUrlEncodedContent(FormFields(html, consent: "maybe")));

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Equal(Errors.AccessDenied, RedirectParameters(response)["error"]);
    }

    // ── implicit and systematic ───────────────────────────────────────────────

    /// <summary>
    /// The server's own admin UI is configured this way: a consent page asking an
    /// administrator to let the server read their profile is a dialog with no decision in it,
    /// and training people to click through consent pages is its own harm.
    /// </summary>
    [Fact]
    public async Task An_implicit_client_never_asks()
    {
        var email = await ArrangeAsync("consent-implicit", ConsentTypes.Implicit);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var response = await browser.GetAsync(AuthorizeUrl("consent-implicit", challenge));

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.True(RedirectParameters(response).ContainsKey("code"));
    }

    /// <summary>
    /// Even under prompt=none: a client that never asks has nothing outstanding to ask about,
    /// so a silent renewal succeeds.
    /// </summary>
    [Fact]
    public async Task An_implicit_client_satisfies_prompt_none_immediately()
    {
        var email = await ArrangeAsync("consent-implicit-silent", ConsentTypes.Implicit);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var response = await browser.GetAsync(
            AuthorizeUrl("consent-implicit-silent", challenge, prompt: "none"));

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.True(RedirectParameters(response).ContainsKey("code"));
    }

    [Fact]
    public async Task A_systematic_client_asks_every_time()
    {
        var email = await ArrangeAsync("consent-systematic", ConsentTypes.Systematic);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var first = await browser.GetAsync(AuthorizeUrl("consent-systematic", challenge));
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);

        var accepted = await SecurityWebApplicationFactory.SubmitConsentAsync(
            browser, first, accept: true);
        Assert.Equal(HttpStatusCode.Found, accepted.StatusCode);
        Assert.True(RedirectParameters(accepted).ContainsKey("code"));

        // Accepting once changes nothing for the next request, which is the whole difference
        // between systematic and explicit.
        var second = await browser.GetAsync(AuthorizeUrl("consent-systematic", challenge));
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
    }

    // ── What the page says (10.7.2) ───────────────────────────────────────────

    [Fact]
    public async Task The_page_names_the_application_the_user_the_company_and_the_scopes()
    {
        var email = await ArrangeAsync("consent-wording", ConsentTypes.Explicit);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var page = await browser.GetAsync(AuthorizeUrl("consent-wording", challenge));
        var html = await page.Content.ReadAsStringAsync();

        Assert.Contains("consent-wording", html);              // the application
        Assert.Contains(email, html);                          // who is consenting
        Assert.Contains("consent-wording Ltd", html);           // which company
        Assert.Contains("Confirm who you are", html);           // openid, in words
        Assert.Contains("Stay signed in when you are not here", html);   // offline_access

        // 10.7.2 asks for "the lifetime of these authorizations". 30 days is the default
        // absolute refresh-token cap, and the figure is read from the options the server
        // enforces rather than written into the page.
        Assert.Contains("30 days", html);

        // No JavaScript on these pages, and nothing that would need any.
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);

        // And the header that makes that enforceable rather than merely true today. Note the
        // one way it differs from the login page's policy: form-action admits https:, because
        // this same endpoint answers a form_post authorization request with a form that POSTs
        // the code to the client's own redirect URI.
        var csp = string.Join(" ", page.Headers.GetValues("Content-Security-Policy"));
        Assert.Contains("default-src 'none'", csp);
        Assert.DoesNotContain("script-src", csp);
        Assert.Contains("form-action 'self' https:", csp);
    }

    // ── The POST leg trusts nothing from the GET leg ───────────────────────────

    /// <summary>
    /// The consent POST is a state change driven by a form, so it carries an antiforgery
    /// token. It cannot be enforced with <c>[ValidateAntiForgeryToken]</c> on the action,
    /// because <c>POST /connect/authorize</c> is also a protocol request (form_post
    /// authorization requests) which carries no token — so only the consent branch is checked,
    /// and this is what pins that down.
    /// </summary>
    [Fact]
    public async Task A_consent_post_without_an_antiforgery_token_is_refused()
    {
        var email = await ArrangeAsync("consent-csrf", ConsentTypes.Explicit);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var page = await browser.GetAsync(AuthorizeUrl("consent-csrf", challenge));
        var html = await page.Content.ReadAsStringAsync();

        var fields = FormFields(html, consent: "accept")
            .Where(f => f.Key != "__RequestVerificationToken")
            .ToList();

        var response = await browser.PostAsync(
            "/connect/authorize", new FormUrlEncodedContent(fields));

        // 400, and nothing redirected to the client: the request is not established as the
        // user's, so there is nobody to answer on their behalf.
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    /// <summary>
    /// The company check runs before consent on the GET and again on the POST, because the
    /// POST is a fresh authorization request. Accepting must not be a way around a membership
    /// that was revoked while the page was on screen.
    /// </summary>
    [Fact]
    public async Task Accepting_is_refused_if_the_company_lost_access_meanwhile()
    {
        var created = await _factory.CreateOidcAppAsync(
            "consent-revoked", ["authorization_code", "refresh_token"],
            ["openid", "offline_access"], consentType: ConsentTypes.Explicit);
        Assert.True(created.Succeeded, created.Error);
        await _factory.EnsureRedirectUriAsync("consent-revoked");

        var tenantId = await _factory.CreateTenantAsync("Revoked Ltd");
        var userId = await _factory.CreateUserAsync("consent.revoked");
        await _factory.AddMemberAsync(tenantId, userId, ["Member"]);
        await _factory.SubscribeAsync(tenantId, "consent-revoked");

        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync("consent.revoked@test.local");

        var page = await browser.GetAsync(AuthorizeUrl("consent-revoked", challenge));
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);

        // The company is deactivated between the page being shown and the user answering it.
        await _factory.DeactivateTenantAsync(tenantId);

        var accepted = await SecurityWebApplicationFactory.SubmitConsentAsync(
            browser, page, accept: true);

        Assert.Equal(HttpStatusCode.Found, accepted.StatusCode);
        var parameters = RedirectParameters(accepted);
        Assert.Equal(Errors.AccessDenied, parameters["error"]);
        Assert.False(parameters.ContainsKey("code"));
    }

    /// <summary>
    /// A scope the client holds no permission for is refused by OpenIddict before the consent
    /// code is reached at all — the outermost of the two defences, and the one that does not
    /// depend on anything this server wrote.
    ///
    /// <para>
    /// It is <b>not</b> sufficient, and CR-23 was wrong to argue that it was: it proves the
    /// POST is a request the client could have made, not that it is the request the page was
    /// shown for, and a scope the client <em>is</em> permitted slipped straight through. That
    /// gap is CR-24's, and <c>ConsentBindingTests</c> is where it is tested; this stays as the
    /// check on the cheaper outer refusal.
    /// </para>
    /// </summary>
    [Fact]
    public async Task A_tampered_form_cannot_widen_beyond_the_clients_permissions()
    {
        var email = await ArrangeAsync("consent-tamper", ConsentTypes.Explicit, ["openid"]);
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        using var browser = await _factory.SignInBrowserAsync(email);

        var page = await browser.GetAsync(
            AuthorizeUrl("consent-tamper", challenge, scope: "openid"));
        var html = await page.Content.ReadAsStringAsync();

        var fields = FormFields(html, consent: "accept")
            .Select(f => f.Key == "scope"
                ? new KeyValuePair<string, string>("scope", "openid admin")
                : f)
            .ToList();

        var response = await browser.PostAsync(
            "/connect/authorize", new FormUrlEncodedContent(fields));

        // OpenIddict answers this one directly rather than on the redirect, which is stricter
        // than the test expected when it was written: there is no redirect at all, so no code
        // and no error travel to the client.
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);

        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains(Errors.InvalidRequest, body);
        Assert.Contains("not allowed to use the specified scope", body);
    }

    // ── Shared form parsing ───────────────────────────────────────────────────

    /// <summary>
    /// The rendered form's own fields, with the consent answer appended. Parsing the HTML
    /// rather than rebuilding the request from what the test knows is deliberate: it makes the
    /// page's hidden fields part of what is asserted, so a parameter dropped between the two
    /// legs shows up here.
    /// </summary>
    private static List<KeyValuePair<string, string>> FormFields(string html, string consent)
    {
        var fields = System.Text.RegularExpressions.Regex.Matches(html, "<input[^>]*>")
            .Select(match => match.Value)
            .Select(tag => (
                Name: System.Text.RegularExpressions.Regex
                    .Match(tag, "name=\"([^\"]+)\"").Groups[1].Value,
                Value: System.Text.RegularExpressions.Regex
                    .Match(tag, "value=\"([^\"]*)\"").Groups[1].Value))
            .Where(field => field.Name.Length > 0)
            .Select(field => new KeyValuePair<string, string>(
                field.Name, WebUtility.HtmlDecode(field.Value)))
            .ToList();

        fields.Add(new KeyValuePair<string, string>("consent", consent));
        return fields;
    }
}
