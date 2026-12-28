using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.Infrastructure.OpenIddict;

/// <summary>What the authorization endpoint should do about consent for one request.</summary>
public enum ConsentOutcome
{
    /// <summary>Issue the code without asking: consent is implicit, or already stored.</summary>
    SignIn,

    /// <summary>Show the consent page.</summary>
    Prompt,

    /// <summary>
    /// Consent is needed but may not be asked for, because the client sent
    /// <c>prompt=none</c>. Answered with <c>consent_required</c> (OIDC Core §3.1.2.6) so the
    /// client knows to retry interactively — never with a page, which is the whole point of
    /// <c>prompt=none</c>.
    /// </summary>
    ConsentRequired,
}

/// <summary>
/// CR-23 / ASVS 5.0 10.7.1: the user consents to each authorization request.
///
/// <para>
/// Before this, <c>ConnectController.Authorize</c> checked the session and the company and
/// signed straight in — every client got a code without the user being asked once. The
/// decision is kept here, as a pure function of the client's consent type and the request's
/// <c>prompt</c>, so the table below can be read and tested without an HTTP pipeline.
/// </para>
///
/// <para>
/// <b>An unset consent type means <c>explicit</c></b>: ask once, then remember. That is the
/// safe reading for applications registered before this existed — they start asking rather
/// than start trusting — and every application this server creates or seeds now sets the
/// value outright, so the fallback only ever covers history.
/// </para>
/// </summary>
public static class ConsentPolicy
{
    /// <summary>
    /// The values the admin API accepts. <c>external</c> is included because OpenIddict
    /// defines it and refusing it silently would be worse than supporting it: it means consent
    /// is recorded somewhere else entirely, so this server may not ask and may not assume —
    /// without a stored authorization such a request can only be refused.
    /// </summary>
    public static readonly string[] Supported =
        [ConsentTypes.Explicit, ConsentTypes.Implicit, ConsentTypes.Systematic, ConsentTypes.External];

    public const string Default = ConsentTypes.Explicit;

    /// <summary>
    /// Normalizes a consent type from the admin API. Case-insensitive, because these arrive as
    /// JSON strings typed by a human; an unknown value is refused with the list rather than
    /// silently replaced by the default, which would leave an application consenting on terms
    /// nobody chose.
    /// </summary>
    public static bool TryNormalize(string? value, out string normalized, out string? error)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            normalized = Default;
            error = null;
            return true;
        }

        var match = Supported.FirstOrDefault(
            supported => string.Equals(supported, value.Trim(), StringComparison.OrdinalIgnoreCase));

        if (match is null)
        {
            normalized = Default;
            error =
                $"'{value}' is not a consent type. Use one of: {string.Join(", ", Supported)}. " +
                $"'{ConsentTypes.Explicit}' asks once and remembers, " +
                $"'{ConsentTypes.Systematic}' asks every time, " +
                $"'{ConsentTypes.Implicit}' never asks (first-party applications only), and " +
                $"'{ConsentTypes.External}' means consent is recorded outside this server.";
            return false;
        }

        normalized = match;
        error = null;
        return true;
    }

    /// <summary>
    /// A public client cannot prove which application it is — it holds no credential, so
    /// anything that can reach its redirect URI can impersonate it. ASVS 5.0 10.7.1 says the
    /// authorization server "must always explicitly prompt the user for consent" when the
    /// client's identity cannot be assured, which is exactly this case.
    ///
    /// <para>
    /// This returns true rather than refusing, because the server's own admin UI is a public
    /// client and is deliberately configured <c>implicit</c>: it is first-party, same-origin,
    /// registered with exact redirect URIs and PKCE-protected, and prompting a user to consent
    /// to the site they are already signed in to teaches them to click through consent pages.
    /// That is a judgement, not a loophole, so it is audited when it is configured and named
    /// in the startup log — the one thing it must not be is invisible.
    /// </para>
    /// </summary>
    public static bool IsUnassuredClientWithoutConsent(string? clientType, string? consentType) =>
        string.Equals(consentType, ConsentTypes.Implicit, StringComparison.OrdinalIgnoreCase)
        && !string.Equals(clientType, ClientTypes.Confidential, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The decision table.
    ///
    /// <list type="table">
    /// <item><term>implicit</term><description>sign in, always — never asked.</description></item>
    /// <item><term>explicit, stored, no prompt=consent</term><description>sign in.</description></item>
    /// <item><term>explicit, nothing stored</term><description>ask, or consent_required under prompt=none.</description></item>
    /// <item><term>explicit, prompt=consent</term><description>ask again, even though something is stored.</description></item>
    /// <item><term>systematic</term><description>ask every time, stored or not.</description></item>
    /// <item><term>external, stored</term><description>sign in.</description></item>
    /// <item><term>external, nothing stored</term><description>consent_required: this server may not ask on another's behalf.</description></item>
    /// </list>
    ///
    /// <para>
    /// <c>prompt=consent</c> is checked before the stored authorization on purpose: a client
    /// that explicitly asks to re-confirm must be able to, or the parameter is decoration.
    /// </para>
    /// </summary>
    public static ConsentOutcome Decide(
        string? consentType, bool hasStoredAuthorization, bool promptNone, bool promptConsent)
    {
        var type = string.IsNullOrWhiteSpace(consentType) ? Default : consentType.Trim();

        if (string.Equals(type, ConsentTypes.Implicit, StringComparison.OrdinalIgnoreCase))
            return ConsentOutcome.SignIn;

        if (string.Equals(type, ConsentTypes.External, StringComparison.OrdinalIgnoreCase))
        {
            return hasStoredAuthorization ? ConsentOutcome.SignIn : ConsentOutcome.ConsentRequired;
        }

        var systematic = string.Equals(type, ConsentTypes.Systematic, StringComparison.OrdinalIgnoreCase);

        // Nothing to ask about only when consent is remembered *and* nobody asked to re-confirm.
        if (!systematic && hasStoredAuthorization && !promptConsent)
            return ConsentOutcome.SignIn;

        // prompt=none and prompt=consent together is a contradiction the client created
        // (OIDC Core §3.1.2.1 allows the combination syntactically). Refusing is the only
        // honest answer: it asked not to be prompted and to be prompted.
        return promptNone ? ConsentOutcome.ConsentRequired : ConsentOutcome.Prompt;
    }
}
