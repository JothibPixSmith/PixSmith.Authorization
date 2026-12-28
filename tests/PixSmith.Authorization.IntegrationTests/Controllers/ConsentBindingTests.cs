using System.Net;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.IntegrationTests.Controllers;

/// <summary>
/// CR-24: an accepted consent grants the scopes of the request the page was shown for, and a
/// POST whose request differs is refused.
///
/// <para>
/// CR-23 re-posted the authorization request as hidden fields and relied on OpenIddict
/// re-validating it plus the antiforgery token. Both hold, and neither answers the question:
/// re-validation proves the POST is a request the client <em>could</em> have made, and the
/// antiforgery token is bound to the session rather than to the form, so it cannot tell one of
/// the user's own pages from another. A page rendered for <c>scope=openid</c> resubmitted as
/// <c>scope=openid api</c> passed every check and stored a grant for a scope the user was
/// never shown. <c>ConsentTicket</c> closes it; these are the tests over real HTTP.
/// </para>
/// </summary>
public sealed class ConsentBindingTests : IAsyncLifetime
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
    /// A client permitted <c>openid</c>, <c>offline_access</c> <b>and</b> <c>api</c>, with a
    /// company that subscribes to it. The permitted-but-not-shown scope is the point: a scope
    /// the client cannot ask for at all is refused by OpenIddict long before the binding, and
    /// testing with one would prove nothing about this control.
    /// </summary>
    private async Task<string> ArrangeAsync(string clientId)
    {
        var created = await _factory.CreateOidcAppAsync(
            clientId, ["authorization_code", "refresh_token"],
            ["openid", "offline_access", "api"], consentType: ConsentTypes.Explicit);
        Assert.True(created.Succeeded, created.Error);

        await _factory.EnsureRedirectUriAsync(clientId);

        var tenantId = await _factory.CreateTenantAsync($"{clientId} Ltd");
        var userId = await _factory.CreateUserAsync(clientId.Replace('-', '.'));
        await _factory.AddMemberAsync(tenantId, userId, ["Member"]);
        await _factory.SubscribeAsync(tenantId, clientId);

        return $"{clientId.Replace('-', '.')}@test.local";
    }

    private static string AuthorizeUrl(
        string clientId, string challenge, string scope, string? redirectUri = null) =>
        $"/connect/authorize?client_id={Uri.EscapeDataString(clientId)}"
        + "&response_type=code"
        + $"&redirect_uri={Uri.EscapeDataString(redirectUri ?? $"{SecurityWebApplicationFactory.RedirectBase}/{clientId}")}"
        + $"&scope={Uri.EscapeDataString(scope)}"
        + $"&code_challenge={challenge}&code_challenge_method=S256&state=st-24";

    /// <summary>
    /// The consent form's fields exactly as rendered, with the answer appended — then whatever
    /// the test wants to change. Parsing the page rather than rebuilding the request is what
    /// makes the ticket part of what is submitted without the test having to know it exists.
    /// </summary>
    private static List<KeyValuePair<string, string>> FormFields(string html, string consent = "accept")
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

    private static List<KeyValuePair<string, string>> With(
        IEnumerable<KeyValuePair<string, string>> fields, string key, string? value)
    {
        var replaced = fields
            .Where(field => value is not null || field.Key != key)
            .Select(field => field.Key == key && value is not null
                ? new KeyValuePair<string, string>(key, value)
                : field)
            .ToList();

        return replaced;
    }

    private sealed record Shown(HttpClient Browser, string Html);

    private async Task<Shown> ShowConsentAsync(
        string clientId, string email, string scope, string? redirectUri = null)
    {
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        var browser = await _factory.SignInBrowserAsync(email);

        var page = await browser.GetAsync(AuthorizeUrl(clientId, challenge, scope, redirectUri));
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);

        return new Shown(browser, await page.Content.ReadAsStringAsync());
    }

    private static Task<HttpResponseMessage> AnswerAsync(
        HttpClient browser, IEnumerable<KeyValuePair<string, string>> fields) =>
        browser.PostAsync("/connect/authorize", new FormUrlEncodedContent(fields));

    /// <summary>
    /// A refusal: 400, nothing redirected anywhere, and no code in the body either. The
    /// "nothing redirected" half matters — a mismatching POST is not established as the user's
    /// answer, so there is nobody to answer on their behalf and the client is told nothing.
    /// </summary>
    private static async Task AssertRefusedAsync(HttpResponseMessage response, string expectedTitle)
    {
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);

        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains(expectedTitle, body);
        Assert.DoesNotContain("code=", body);
    }

    /// <summary>
    /// How the <c>api</c> scope reads on the page. It is a seeded OpenIddict scope with its
    /// own <c>DisplayName</c>, and a registered scope's wording beats the built-in table in
    /// <c>ScopeDescriptions</c> — so this is "API Access", not the table's sentence.
    /// </summary>
    private const string ApiScopeTitle = "API Access";

    private const string Mismatch = "This is not the request you were asked about.";
    private const string Expired = "The consent form has expired.";

    // ── The regression ────────────────────────────────────────────────────────

    /// <summary>
    /// The attack, end to end. Before CR-24 this returned a code and stored a permanent grant
    /// covering <c>api</c>, on a page whose only line was "Confirm who you are".
    /// </summary>
    [Fact]
    public async Task A_scope_the_page_did_not_show_is_refused_even_when_the_client_may_ask_for_it()
    {
        var email = await ArrangeAsync("bind-widen");
        var shown = await ShowConsentAsync("bind-widen", email, "openid");

        // The page said "Confirm who you are" and nothing else. ApiScopeTitle, not the
        // built-in wording: "api" is a seeded OpenIddict scope and a registered scope's own
        // display name wins over the table in ScopeDescriptions.
        Assert.Contains("Confirm who you are", shown.Html);
        Assert.DoesNotContain(ApiScopeTitle, shown.Html);

        var response = await AnswerAsync(
            shown.Browser, With(FormFields(shown.Html), "scope", "openid api"));

        await AssertRefusedAsync(response, Mismatch);

        // And nothing was remembered: the next request still asks.
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        var again = await shown.Browser.GetAsync(
            AuthorizeUrl("bind-widen", challenge, "openid"));
        Assert.Equal(HttpStatusCode.OK, again.StatusCode);

        shown.Browser.Dispose();
    }

    /// <summary>
    /// The same, for the scope that would be worth having. <c>api</c> is permitted to this
    /// client and invisible on a page rendered for <c>openid</c> alone.
    /// </summary>
    [Fact]
    public async Task The_granted_scopes_are_the_ones_the_page_was_shown_for()
    {
        var email = await ArrangeAsync("bind-granted");

        // Accept honestly, for openid only.
        var shown = await ShowConsentAsync("bind-granted", email, "openid");
        var accepted = await AnswerAsync(shown.Browser, FormFields(shown.Html));
        Assert.Equal(HttpStatusCode.Found, accepted.StatusCode);

        // The stored grant covers openid and nothing more, so asking for api now produces a
        // fresh page rather than a silent upgrade. That is what "the page was the grant" buys.
        var (_, challenge) = SecurityWebApplicationFactory.CreatePkcePair();
        var wider = await shown.Browser.GetAsync(
            AuthorizeUrl("bind-granted", challenge, "openid api"));

        Assert.Equal(HttpStatusCode.OK, wider.StatusCode);
        Assert.Contains(ApiScopeTitle, await wider.Content.ReadAsStringAsync());

        shown.Browser.Dispose();
    }

    /// <summary>
    /// Narrowing is refused too. Not an escalation — but "the answer matches the question" is
    /// a cheaper rule to hold, and to read, than "the answer is no worse than the question".
    /// </summary>
    [Fact]
    public async Task A_narrowed_scope_is_refused()
    {
        var email = await ArrangeAsync("bind-narrow");
        var shown = await ShowConsentAsync("bind-narrow", email, "openid api");

        var response = await AnswerAsync(
            shown.Browser, With(FormFields(shown.Html), "scope", "openid"));

        await AssertRefusedAsync(response, Mismatch);
        shown.Browser.Dispose();
    }

    // ── The parameters that are not scopes ────────────────────────────────────

    /// <summary>
    /// <c>redirect_uri</c> decides where the code goes. A client may register several, so
    /// swapping one registered URI for another passes OpenIddict's own check — and sends the
    /// code somewhere the consent page never mentioned.
    /// </summary>
    [Fact]
    public async Task A_redirect_uri_swapped_for_another_registered_one_is_refused()
    {
        var email = await ArrangeAsync("bind-redirect");
        const string second = "https://test.local/callback/bind-redirect-second";
        await _factory.AddRedirectUriAsync("bind-redirect", second);

        var shown = await ShowConsentAsync("bind-redirect", email, "openid");

        var response = await AnswerAsync(
            shown.Browser, With(FormFields(shown.Html), "redirect_uri", second));

        await AssertRefusedAsync(response, Mismatch);
        shown.Browser.Dispose();
    }

    /// <summary>
    /// <c>code_challenge</c> decides who can redeem the code. Swapping it for the attacker's
    /// own is code injection and needs no scope change at all.
    /// </summary>
    [Fact]
    public async Task A_swapped_code_challenge_is_refused()
    {
        var email = await ArrangeAsync("bind-pkce");
        var shown = await ShowConsentAsync("bind-pkce", email, "openid");

        var (_, attackerChallenge) = SecurityWebApplicationFactory.CreatePkcePair();

        var response = await AnswerAsync(
            shown.Browser, With(FormFields(shown.Html), "code_challenge", attackerChallenge));

        await AssertRefusedAsync(response, Mismatch);
        shown.Browser.Dispose();
    }

    // ── The ticket itself ─────────────────────────────────────────────────────

    [Fact]
    public async Task A_post_with_no_ticket_is_refused()
    {
        var email = await ArrangeAsync("bind-noticket");
        var shown = await ShowConsentAsync("bind-noticket", email, "openid");

        var response = await AnswerAsync(
            shown.Browser, With(FormFields(shown.Html), "consent_ticket", null));

        await AssertRefusedAsync(response, Expired);
        shown.Browser.Dispose();
    }

    [Fact]
    public async Task A_tampered_ticket_is_refused()
    {
        var email = await ArrangeAsync("bind-tampered");
        var shown = await ShowConsentAsync("bind-tampered", email, "openid");

        var fields = FormFields(shown.Html);
        var ticket = fields.Single(f => f.Key == "consent_ticket").Value;
        var tampered = ticket[..^2] + (ticket[^2] == 'A' ? 'B' : 'A') + ticket[^1];

        await AssertRefusedAsync(
            await AnswerAsync(shown.Browser, With(fields, "consent_ticket", tampered)),
            Expired);

        shown.Browser.Dispose();
    }

    /// <summary>
    /// One user's consent page, answered in another user's session. Both are legitimate users
    /// of the same client, and the ticket is genuine — the subject sealed inside it is the
    /// only thing that refuses this.
    /// </summary>
    [Fact]
    public async Task A_ticket_cannot_be_answered_in_another_users_session()
    {
        var email = await ArrangeAsync("bind-transfer");

        var tenantId = await _factory.CreateTenantAsync("bind-transfer Second Ltd");
        var otherId = await _factory.CreateUserAsync("bind.transfer.other");
        await _factory.AddMemberAsync(tenantId, otherId, ["Member"]);
        await _factory.SubscribeAsync(tenantId, "bind-transfer");

        var shown = await ShowConsentAsync("bind-transfer", email, "openid");
        var fields = FormFields(shown.Html);

        using var otherBrowser = await _factory.SignInBrowserAsync("bind.transfer.other@test.local");

        // The other session's own antiforgery token, so only the ticket's subject is in play.
        var otherPage = await otherBrowser.GetAsync("/Account/Login");
        var otherToken = System.Text.RegularExpressions.Regex.Match(
            await otherPage.Content.ReadAsStringAsync(),
            "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;

        var response = await AnswerAsync(
            otherBrowser, With(fields, "__RequestVerificationToken", otherToken));

        await AssertRefusedAsync(response, Mismatch);
        shown.Browser.Dispose();
    }

    // ── What must keep working ────────────────────────────────────────────────

    /// <summary>
    /// Denying is checked before the ticket, deliberately: refusing is always allowed, and a
    /// page that has gone stale must not leave the client waiting on a redirect because the
    /// user said no.
    /// </summary>
    [Fact]
    public async Task Denying_still_works_without_a_valid_ticket()
    {
        var email = await ArrangeAsync("bind-deny");
        var shown = await ShowConsentAsync("bind-deny", email, "openid");

        var response = await AnswerAsync(
            shown.Browser,
            With(FormFields(shown.Html, consent: "deny"), "consent_ticket", null));

        Assert.Equal(HttpStatusCode.Found, response.StatusCode);
        Assert.Contains($"error={Errors.AccessDenied}", response.Headers.Location!.Query);
        Assert.Contains("state=st-24", response.Headers.Location!.Query);

        shown.Browser.Dispose();
    }

    /// <summary>
    /// The page renders the ticket, and renders it as one opaque field. If this ever fails
    /// because the field was renamed, every POST above would start being refused for the wrong
    /// reason — which is a safe direction, but not a working server.
    /// </summary>
    [Fact]
    public async Task The_page_carries_exactly_one_ticket_and_nothing_readable()
    {
        var email = await ArrangeAsync("bind-render");
        var shown = await ShowConsentAsync("bind-render", email, "openid api");

        var tickets = FormFields(shown.Html).Where(f => f.Key == "consent_ticket").ToList();

        Assert.Single(tickets);
        Assert.NotEmpty(tickets[0].Value);

        // Sealed, not merely signed: the request it describes is not readable off the page.
        Assert.DoesNotContain("bind-render", tickets[0].Value);
        Assert.DoesNotContain("openid", tickets[0].Value);

        shown.Browser.Dispose();
    }
}
