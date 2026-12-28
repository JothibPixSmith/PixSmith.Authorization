using Microsoft.AspNetCore.DataProtection;
using PixSmith.Authorization.Infrastructure.OpenIddict;
using Xunit;

namespace PixSmith.Authorization.UnitTests.Services;

/// <summary>
/// CR-24: the consent page's answer is bound to the request the page was rendered for.
///
/// <para>
/// The hole this closes was in CR-23's reasoning rather than in its code. The consent POST
/// re-posted the authorization request as hidden fields and leaned on the antiforgery token to
/// keep it honest — but that token is bound to the session, not to the form, so it cannot tell
/// one of the user's own pages from another. A page rendered for <c>scope=openid</c> submitted
/// as <c>scope=openid admin</c> passed every check: OpenIddict validated it as a request the
/// client was permitted to make, the company check passed, the antiforgery token was the
/// user's own, and the server stored a grant for a scope nobody was shown.
/// </para>
///
/// <para>
/// These tests are the comparison itself. The integration suite covers the seam — that the
/// endpoint issues a ticket, refuses a mismatch with a 400, and grants the ticket's scopes.
/// </para>
/// </summary>
public sealed class ConsentTicketTests
{
    /// <summary>
    /// The real clock, not a fixed instant. Expiry is Data Protection's own and is checked
    /// against the system clock inside <c>Unprotect</c>, so a ticket issued "at" a fixed date
    /// is simply an expired ticket — every test here failed with <c>Invalid</c> until this
    /// stopped being a constant. <c>An_expired_ticket_is_refused</c> is the one that wants a
    /// stated time, and states it.
    /// </summary>
    private static DateTimeOffset Now => DateTimeOffset.UtcNow;
    private const string Subject = "e5c1a6b2-0000-4000-8000-000000000001";

    private static IDataProtector Protector() =>
        ConsentTicket.CreateProtector(DataProtectionProvider.Create(nameof(ConsentTicketTests)));

    private static List<KeyValuePair<string, string>> Request(
        string scope = "openid profile",
        string clientId = "myapp-web",
        string redirectUri = "https://myapp.local/callback",
        params (string Key, string Value)[] extra)
    {
        var parameters = new List<KeyValuePair<string, string>>
        {
            new("client_id", clientId),
            new("response_type", "code"),
            new("redirect_uri", redirectUri),
            new("scope", scope),
            new("code_challenge", "oL1YQ0-y0wnZ1hZ3K8tQ2m4R6s8U0w2Y4a6C8e0G2i4"),
            new("code_challenge_method", "S256"),
            new("state", "st-1"),
        };

        parameters.AddRange(extra.Select(e => new KeyValuePair<string, string>(e.Key, e.Value)));
        return parameters;
    }

    private static ConsentTicket.Refusal Redeem(
        string? ticket,
        IEnumerable<KeyValuePair<string, string>> parameters,
        out string[] scopes,
        string subject = Subject,
        IDataProtector? protector = null) =>
        ConsentTicket.Redeem(protector ?? Protector(), ticket, subject, parameters, out scopes);

    // ── The happy path ────────────────────────────────────────────────────────

    [Fact]
    public void An_unchanged_request_is_accepted_and_yields_its_scopes()
    {
        var protector = Protector();
        var parameters = Request();

        var ticket = ConsentTicket.Issue(protector, Subject, parameters, Now);

        Assert.Equal(
            ConsentTicket.Refusal.None,
            Redeem(ticket, parameters, out var scopes, protector: protector));

        Assert.Equal(["openid", "profile"], scopes);
    }

    /// <summary>
    /// The form adds three fields of its own. None of them was part of the authorization
    /// request, so none may take part in the comparison — otherwise every POST would be a
    /// mismatch, which is the way this control fails loudly rather than quietly, but fails
    /// all the same.
    /// </summary>
    [Fact]
    public void The_forms_own_fields_are_not_part_of_the_comparison()
    {
        var protector = Protector();
        var parameters = Request();
        var ticket = ConsentTicket.Issue(protector, Subject, parameters, Now);

        var posted = new List<KeyValuePair<string, string>>(parameters)
        {
            new("consent", "accept"),
            new("__RequestVerificationToken", "CfDJ8…"),
            new(ConsentTicket.FieldName, ticket),
        };

        Assert.Equal(
            ConsentTicket.Refusal.None, Redeem(ticket, posted, out _, protector: protector));
    }

    /// <summary>
    /// A browser submits hidden fields in document order, but nothing in HTTP promises that,
    /// and a legitimate answer must not depend on it.
    /// </summary>
    [Fact]
    public void Field_order_does_not_matter()
    {
        var protector = Protector();
        var parameters = Request();
        var ticket = ConsentTicket.Issue(protector, Subject, parameters, Now);

        var reordered = parameters.AsEnumerable().Reverse().ToList();

        Assert.Equal(
            ConsentTicket.Refusal.None, Redeem(ticket, reordered, out _, protector: protector));
    }

    // ── The scope case, which is the point ────────────────────────────────────

    /// <summary>
    /// The attack. <c>admin</c> is a scope the client may well be permitted, so every check
    /// CR-23 ran passes; what fails is that the user was never shown it.
    /// </summary>
    [Fact]
    public void A_widened_scope_is_refused()
    {
        var protector = Protector();
        var ticket = ConsentTicket.Issue(protector, Subject, Request(scope: "openid"), Now);

        Assert.Equal(
            ConsentTicket.Refusal.ScopeChanged,
            Redeem(ticket, Request(scope: "openid admin"), out var scopes, protector: protector));

        Assert.Empty(scopes);
    }

    /// <summary>
    /// A narrowed scope is refused too. It is not an escalation, but "the answer matches the
    /// question" is a cheaper rule to hold than "the answer is no worse than the question", and
    /// a client that wants a narrower grant can ask for one.
    /// </summary>
    [Fact]
    public void A_narrowed_scope_is_refused()
    {
        var protector = Protector();
        var ticket = ConsentTicket.Issue(protector, Subject, Request(scope: "openid profile"), Now);

        Assert.Equal(
            ConsentTicket.Refusal.ScopeChanged,
            Redeem(ticket, Request(scope: "openid"), out _, protector: protector));
    }

    /// <summary>
    /// Reordering the scope *string* is a different string, and the page said one of them.
    /// Refusing is the honest answer and costs nothing: no client reorders its own scopes
    /// between the two legs, because it does not touch the second leg at all.
    /// </summary>
    [Fact]
    public void Reordering_the_scope_value_is_refused()
    {
        var protector = Protector();
        var ticket = ConsentTicket.Issue(protector, Subject, Request(scope: "openid profile"), Now);

        Assert.Equal(
            ConsentTicket.Refusal.ScopeChanged,
            Redeem(ticket, Request(scope: "profile openid"), out _, protector: protector));
    }

    // ── Everything else about the request ─────────────────────────────────────

    /// <summary>
    /// <c>redirect_uri</c> decides where the code is delivered, and a client may register
    /// several. Swapping it between the page and the answer sends the code somewhere the user
    /// was never shown, without changing a single scope.
    /// </summary>
    [Fact]
    public void A_swapped_redirect_uri_is_refused()
    {
        var protector = Protector();
        var ticket = ConsentTicket.Issue(protector, Subject, Request(), Now);

        Assert.Equal(
            ConsentTicket.Refusal.RequestChanged,
            Redeem(ticket, Request(redirectUri: "https://myapp.local/other"), out _,
                protector: protector));
    }

    /// <summary>
    /// <c>code_challenge</c> decides who can redeem the code. Swapping it for the attacker's
    /// own challenge is PKCE injection, and it needs no scope change either.
    /// </summary>
    [Fact]
    public void A_swapped_code_challenge_is_refused()
    {
        var protector = Protector();
        var parameters = Request();
        var ticket = ConsentTicket.Issue(protector, Subject, parameters, Now);

        var tampered = parameters
            .Select(p => p.Key == "code_challenge"
                ? new KeyValuePair<string, string>(p.Key, "Zm9yZ2VkLWNoYWxsZW5nZS12YWx1ZS1oZXJl")
                : p)
            .ToList();

        Assert.Equal(
            ConsentTicket.Refusal.RequestChanged,
            Redeem(ticket, tampered, out _, protector: protector));
    }

    [Fact]
    public void A_swapped_client_id_is_refused()
    {
        var protector = Protector();
        var ticket = ConsentTicket.Issue(protector, Subject, Request(), Now);

        Assert.Equal(
            ConsentTicket.Refusal.RequestChanged,
            Redeem(ticket, Request(clientId: "another-app"), out _, protector: protector));
    }

    [Fact]
    public void An_added_parameter_is_refused()
    {
        var protector = Protector();
        var ticket = ConsentTicket.Issue(protector, Subject, Request(), Now);

        Assert.Equal(
            ConsentTicket.Refusal.RequestChanged,
            Redeem(ticket, Request(extra: [("prompt", "none")]), out _, protector: protector));
    }

    [Fact]
    public void A_removed_parameter_is_refused()
    {
        var protector = Protector();
        var parameters = Request();
        var ticket = ConsentTicket.Issue(protector, Subject, parameters, Now);

        Assert.Equal(
            ConsentTicket.Refusal.RequestChanged,
            Redeem(ticket, parameters.Where(p => p.Key != "state").ToList(), out _,
                protector: protector));
    }

    /// <summary>
    /// A duplicated parameter is a different request, and which copy wins is OpenIddict's
    /// business, not this comparison's. Collapsing duplicates in the canonical form would let
    /// a second copy be added freely — which is the whole attack, smuggled past a comparison
    /// that only looks at one of them.
    ///
    /// <para>
    /// Reported as <c>ScopeChanged</c> rather than <c>RequestChanged</c>: the refusal is
    /// decided on the whole canonical string, where both copies are present, and only the
    /// *diagnosis* reads the string back into a dictionary, where the second copy wins. That
    /// is the more useful of the two messages here, so it is asserted as the behaviour rather
    /// than worked around.
    /// </para>
    /// </summary>
    [Fact]
    public void A_duplicated_parameter_is_refused()
    {
        var protector = Protector();
        var parameters = Request(scope: "openid");
        var ticket = ConsentTicket.Issue(protector, Subject, parameters, Now);

        var duplicated = new List<KeyValuePair<string, string>>(parameters)
        {
            new("scope", "openid admin"),
        };

        Assert.Equal(
            ConsentTicket.Refusal.ScopeChanged,
            Redeem(ticket, duplicated, out var scopes, protector: protector));

        Assert.Empty(scopes);

        // And a duplicate of something other than scope is refused too, where the dictionary
        // reading cannot explain it away.
        var duplicatedState = new List<KeyValuePair<string, string>>(parameters)
        {
            new("state", "st-1"),
        };

        Assert.Equal(
            ConsentTicket.Refusal.RequestChanged,
            Redeem(ticket, duplicatedState, out _, protector: protector));
    }

    // ── The canonical form has to be unambiguous ──────────────────────────────

    /// <summary>
    /// The reason the canonical form is length-prefixed rather than delimited. With
    /// <c>a=1&amp;b=2</c> as the encoding, a single parameter <c>a</c> whose value is
    /// <c>1&amp;b=2</c> canonicalizes identically — and a value is attacker-chosen, so that is
    /// a forged boundary rather than a curiosity. Both directions are checked, because the
    /// bug would let either request be answered with the other's ticket.
    /// </summary>
    [Fact]
    public void A_value_cannot_forge_a_field_boundary()
    {
        var protector = Protector();

        List<KeyValuePair<string, string>> twoFields =
            [new("a", "1"), new("b", "2")];
        List<KeyValuePair<string, string>> oneFieldPretendingToBeTwo =
            [new("a", "1&b=2")];

        var twoTicket = ConsentTicket.Issue(protector, Subject, twoFields, Now);
        var oneTicket = ConsentTicket.Issue(protector, Subject, oneFieldPretendingToBeTwo, Now);

        Assert.Equal(
            ConsentTicket.Refusal.RequestChanged,
            Redeem(twoTicket, oneFieldPretendingToBeTwo, out _, protector: protector));

        Assert.Equal(
            ConsentTicket.Refusal.RequestChanged,
            Redeem(oneTicket, twoFields, out _, protector: protector));
    }

    /// <summary>
    /// The same, for a value that mimics the length prefix itself.
    /// </summary>
    [Fact]
    public void A_value_cannot_forge_a_length_prefix()
    {
        var protector = Protector();

        List<KeyValuePair<string, string>> actual = [new("a", "1:b2:xy")];
        List<KeyValuePair<string, string>> mimic = [new("a", "1"), new("b", "xy")];

        var ticket = ConsentTicket.Issue(protector, Subject, actual, Now);

        Assert.Equal(
            ConsentTicket.Refusal.RequestChanged,
            Redeem(ticket, mimic, out _, protector: protector));
    }

    /// <summary>
    /// The subject is sealed in under a key no OAuth parameter can have — parameter names
    /// cannot contain a colon — so a request cannot carry a field that impersonates it.
    /// </summary>
    [Fact]
    public void A_parameter_cannot_impersonate_the_subject_binding()
    {
        var protector = Protector();
        var ticket = ConsentTicket.Issue(protector, Subject, Request(), Now);

        var spoofed = Request(extra: [("sub:bound", Subject)]);

        Assert.NotEqual(
            ConsentTicket.Refusal.None, Redeem(ticket, spoofed, out _, protector: protector));
    }

    // ── Who it was issued to ──────────────────────────────────────────────────

    /// <summary>
    /// One user's consent page, answered in another user's session. Without the subject in the
    /// ticket this is a valid ticket for a valid request and would be accepted — and the grant
    /// would be stored against whoever is signed in now.
    /// </summary>
    [Fact]
    public void A_ticket_is_not_transferable_between_users()
    {
        var protector = Protector();
        var parameters = Request();
        var ticket = ConsentTicket.Issue(protector, Subject, parameters, Now);

        Assert.Equal(
            ConsentTicket.Refusal.WrongSubject,
            Redeem(ticket, parameters, out _,
                subject: "e5c1a6b2-0000-4000-8000-000000000002", protector: protector));
    }

    // ── The seal itself ───────────────────────────────────────────────────────

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void A_missing_ticket_is_refused(string? missing) =>
        Assert.Equal(
            ConsentTicket.Refusal.Missing, Redeem(missing, Request(), out _));

    [Fact]
    public void A_tampered_ticket_is_refused()
    {
        var protector = Protector();
        var parameters = Request();
        var ticket = ConsentTicket.Issue(protector, Subject, parameters, Now);

        // One character, anywhere past the version header.
        var tampered = ticket[..^2] + (ticket[^2] == 'A' ? 'B' : 'A') + ticket[^1];

        Assert.Equal(
            ConsentTicket.Refusal.Invalid,
            Redeem(tampered, parameters, out _, protector: protector));
    }

    [Fact]
    public void Nonsense_is_refused_rather_than_thrown()
    {
        Assert.Equal(
            ConsentTicket.Refusal.Invalid,
            Redeem("not-a-ticket", Request(), out _));
    }

    /// <summary>
    /// Expiry is Data Protection's own, so the clock is the system clock rather than an
    /// injected one. Re-issuing with a lifetime already in the past is how that is exercised
    /// without waiting a quarter of an hour.
    /// </summary>
    [Fact]
    public void An_expired_ticket_is_refused()
    {
        var protector = Protector();
        var parameters = Request();

        var stale = ConsentTicket.Issue(
            protector, Subject, parameters,
            DateTimeOffset.UtcNow - ConsentTicket.Lifetime - TimeSpan.FromMinutes(1));

        Assert.Equal(
            ConsentTicket.Refusal.Invalid,
            Redeem(stale, parameters, out _, protector: protector));
    }

    [Fact]
    public void A_ticket_sealed_for_another_purpose_is_refused()
    {
        var provider = DataProtectionProvider.Create(nameof(ConsentTicketTests));
        var parameters = Request();

        // A password reset token, an Identity cookie or anything else from this key ring.
        var foreign = provider.CreateProtector("PixSmith.Authorization.SomethingElse")
            .ToTimeLimitedDataProtector()
            .Protect("whatever it contained", DateTimeOffset.UtcNow.AddHours(1));

        Assert.Equal(
            ConsentTicket.Refusal.Invalid,
            ConsentTicket.Redeem(
                ConsentTicket.CreateProtector(provider), foreign, Subject, parameters, out _));
    }

    /// <summary>
    /// And a ticket from another deployment's key ring. This is the property that makes the
    /// ticket worth anything: it cannot be minted without the server's keys.
    /// </summary>
    [Fact]
    public void A_ticket_from_another_key_ring_is_refused()
    {
        var parameters = Request();

        var elsewhere = ConsentTicket.Issue(
            ConsentTicket.CreateProtector(DataProtectionProvider.Create("another-deployment")),
            Subject, parameters, Now);

        Assert.Equal(
            ConsentTicket.Refusal.Invalid,
            Redeem(elsewhere, parameters, out _));
    }

    /// <summary>
    /// The ticket is sealed, not merely signed: the parameters it carries are not readable
    /// from it. Not a requirement — nothing in an authorization request is secret from the
    /// user holding the page — but it is what Data Protection gives, and asserting it stops a
    /// later "simplification" to a plain HMAC going unnoticed.
    /// </summary>
    [Fact]
    public void The_ticket_does_not_disclose_the_request()
    {
        var ticket = ConsentTicket.Issue(Protector(), Subject, Request(), Now);

        Assert.DoesNotContain("myapp-web", ticket);
        Assert.DoesNotContain("openid", ticket);
        Assert.DoesNotContain(Subject, ticket);
    }
}
