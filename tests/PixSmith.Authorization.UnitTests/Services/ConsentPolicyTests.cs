using PixSmith.Authorization.Infrastructure.OpenIddict;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.UnitTests.Services;

/// <summary>
/// CR-23: the consent decision table. Kept here rather than in the integration suite because
/// the table has seven interesting rows and driving each one through a browser flow would say
/// nothing the table does not — the integration suite covers the seam instead (that the
/// endpoint consults this, shows a page, and remembers an acceptance).
/// </summary>
public sealed class ConsentPolicyTests
{
    // ── The table ─────────────────────────────────────────────────────────────

    [Theory]
    // implicit: never asked, whatever the request says.
    [InlineData(ConsentTypes.Implicit, false, false, false, ConsentOutcome.SignIn)]
    [InlineData(ConsentTypes.Implicit, false, true, false, ConsentOutcome.SignIn)]
    [InlineData(ConsentTypes.Implicit, false, false, true, ConsentOutcome.SignIn)]
    // explicit: ask once, then remember.
    [InlineData(ConsentTypes.Explicit, false, false, false, ConsentOutcome.Prompt)]
    [InlineData(ConsentTypes.Explicit, true, false, false, ConsentOutcome.SignIn)]
    // explicit + prompt=consent: ask again, stored or not.
    [InlineData(ConsentTypes.Explicit, true, false, true, ConsentOutcome.Prompt)]
    // explicit + prompt=none: refuse rather than show a page.
    [InlineData(ConsentTypes.Explicit, false, true, false, ConsentOutcome.ConsentRequired)]
    [InlineData(ConsentTypes.Explicit, true, true, false, ConsentOutcome.SignIn)]
    // systematic: every time, stored or not.
    [InlineData(ConsentTypes.Systematic, true, false, false, ConsentOutcome.Prompt)]
    [InlineData(ConsentTypes.Systematic, true, true, false, ConsentOutcome.ConsentRequired)]
    // external: this server may neither ask nor assume.
    [InlineData(ConsentTypes.External, true, false, false, ConsentOutcome.SignIn)]
    [InlineData(ConsentTypes.External, false, false, false, ConsentOutcome.ConsentRequired)]
    [InlineData(ConsentTypes.External, false, false, true, ConsentOutcome.ConsentRequired)]
    public void Decide_follows_the_table(
        string consentType, bool stored, bool promptNone, bool promptConsent,
        ConsentOutcome expected) =>
        Assert.Equal(expected, ConsentPolicy.Decide(consentType, stored, promptNone, promptConsent));

    /// <summary>
    /// prompt=none and prompt=consent together is a contradiction the client created. It must
    /// not resolve to a page — prompt=none is the half that is about what the user sees.
    /// </summary>
    [Fact]
    public void Prompt_none_wins_over_prompt_consent()
    {
        Assert.Equal(
            ConsentOutcome.ConsentRequired,
            ConsentPolicy.Decide(ConsentTypes.Explicit, hasStoredAuthorization: true,
                promptNone: true, promptConsent: true));
    }

    // ── The fallback ──────────────────────────────────────────────────────────

    /// <summary>
    /// An application registered before CR-23 has no consent type. Reading that as "no consent
    /// needed" would have silently exempted every existing client from the control this CR
    /// adds, which is the one failure that would have looked like success.
    /// </summary>
    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void An_unset_consent_type_asks(string? unset)
    {
        Assert.Equal(ConsentTypes.Explicit, ConsentPolicy.Default);
        Assert.Equal(ConsentOutcome.Prompt, ConsentPolicy.Decide(unset, false, false, false));
        Assert.Equal(ConsentOutcome.SignIn, ConsentPolicy.Decide(unset, true, false, false));
    }

    // ── Normalization ─────────────────────────────────────────────────────────

    [Theory]
    [InlineData("explicit", ConsentTypes.Explicit)]
    [InlineData("EXPLICIT", ConsentTypes.Explicit)]
    [InlineData("  Implicit  ", ConsentTypes.Implicit)]
    [InlineData("systematic", ConsentTypes.Systematic)]
    [InlineData("external", ConsentTypes.External)]
    public void TryNormalize_accepts_the_four_types_in_any_case(string input, string expected)
    {
        Assert.True(ConsentPolicy.TryNormalize(input, out var normalized, out var error));
        Assert.Equal(expected, normalized);
        Assert.Null(error);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void TryNormalize_reads_omission_as_explicit(string? omitted)
    {
        Assert.True(ConsentPolicy.TryNormalize(omitted, out var normalized, out _));
        Assert.Equal(ConsentTypes.Explicit, normalized);
    }

    /// <summary>
    /// A typo must not become a silent default: "implict" resolving to explicit would be a
    /// client asking never to prompt and quietly prompting, and the other way round for a
    /// mistyped "explicit" it would be a client that was supposed to ask and never does.
    /// </summary>
    [Fact]
    public void TryNormalize_refuses_an_unknown_value_and_lists_the_options()
    {
        Assert.False(ConsentPolicy.TryNormalize("implict", out _, out var error));
        Assert.NotNull(error);
        Assert.Contains("implict", error);
        foreach (var supported in ConsentPolicy.Supported)
            Assert.Contains(supported, error);
    }

    // ── The audited combination ───────────────────────────────────────────────

    [Theory]
    [InlineData(ClientTypes.Public, ConsentTypes.Implicit, true)]
    [InlineData(ClientTypes.Confidential, ConsentTypes.Implicit, false)]
    [InlineData(ClientTypes.Public, ConsentTypes.Explicit, false)]
    [InlineData(ClientTypes.Public, ConsentTypes.Systematic, false)]
    [InlineData(null, ConsentTypes.Implicit, true)]
    public void A_public_client_that_never_prompts_is_identified(
        string? clientType, string consentType, bool expected) =>
        Assert.Equal(expected,
            ConsentPolicy.IsUnassuredClientWithoutConsent(clientType, consentType));
}
