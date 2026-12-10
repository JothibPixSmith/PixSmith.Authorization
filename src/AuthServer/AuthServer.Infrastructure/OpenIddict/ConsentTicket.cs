using System.Text;
using Microsoft.AspNetCore.DataProtection;

namespace PixSmith.Authorization.Infrastructure.OpenIddict;

/// <summary>
/// CR-24: binds an accepted consent to the authorization request the page was shown for.
///
/// <para>
/// CR-23 re-posted the original request's parameters as hidden fields and relied on the
/// antiforgery token to keep the POST honest. That was not enough, and the reasoning that said
/// it was had a hole in it: <b>the antiforgery token is bound to the session, not to the
/// form.</b> It is the same token on every page the user is served, so it authenticates "this
/// browser, signed in as this user" and says nothing about which consent page the submitted
/// values came from. A page rendered for <c>scope=openid</c> could therefore be submitted as a
/// grant for <c>api</c> or <c>admin</c> — any scope the client is permitted — and the server
/// would store exactly what it was handed. The user saw "Confirm who you are" and granted the
/// API.
/// </para>
///
/// <para>
/// So the page also carries a ticket: the request's parameters, canonicalized and sealed with
/// Data Protection (signed and encrypted, with an expiry), under a purpose of its own. On the
/// POST the ticket is unsealed and the submitted parameters are canonicalized again and
/// compared. Any difference is refused — not only in <c>scope</c>, though that is the one with
/// teeth, because <c>redirect_uri</c> decides where the code is delivered and
/// <c>code_challenge</c> decides who can redeem it. The scopes that are granted are read back
/// out of the ticket rather than off the form, so the thing the page was rendered from is also
/// the thing that is authoritative.
/// </para>
///
/// <para>
/// What this is <b>not</b>: single-use. The same ticket answers the same request as often as
/// it is submitted inside its window, which issues another authorization code each time — and
/// that was already true of the consent form before any of this, since nothing stopped a user
/// pressing Allow twice. Every such code is single-use, bound to the same
/// <c>code_challenge</c> and delivered to the same redirect URI, so a replay buys an attacker
/// a code they still cannot redeem. Making the ticket single-use would need the server-side
/// state this deliberately avoids, to defend against the user doing something they are
/// entitled to do.
/// </para>
///
/// <para>
/// Data Protection rather than a server-side table: there is nothing here worth a row, a
/// cleanup sweep and a second place for state to go stale. The cost is that the ticket is only
/// as good as the key ring — which this server already persists for the Identity cookie and
/// the reset tokens (<c>DataProtection:KeyPath</c>), so a deployment that gets this wrong has
/// larger problems already. A ticket sealed under a key that has since gone is refused and the
/// user starts the flow again, which is the same outcome as letting the page go stale.
/// </para>
/// </summary>
public static class ConsentTicket
{
    /// <summary>
    /// The Data Protection purpose. Its own, so a ticket cannot be presented as a password
    /// reset token or an Identity cookie, nor those as a ticket. The <c>v1</c> is the version
    /// of the canonical form below: changing that form means changing this string, which
    /// invalidates every ticket in flight rather than comparing new canonicalizations against
    /// old ones.
    /// </summary>
    public const string Purpose = "PixSmith.Authorization.Consent.v1";

    /// <summary>
    /// The form field the sealed ticket travels in. Excluded from the canonical form for the
    /// obvious reason, along with the antiforgery token and the accept/deny answer — none of
    /// the three were part of the authorization request the ticket describes.
    /// </summary>
    public const string FieldName = "consent_ticket";

    private static readonly string[] NotPartOfTheRequest =
        [FieldName, "consent", "__RequestVerificationToken"];

    /// <summary>
    /// How long a consent page stays answerable. Long enough to read the page and think about
    /// it, short enough that a form left open in a tab overnight is not a grant waiting to be
    /// submitted. Not configurable: there is no deployment-shaped reason to differ, and a
    /// window that can be widened by configuration is a window that will be.
    /// </summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(15);

    /// <summary>Why a ticket was refused. The caller turns this into a message.</summary>
    public enum Refusal
    {
        None,

        /// <summary>No ticket on the form at all.</summary>
        Missing,

        /// <summary>Unsealed, expired, or sealed under a key or purpose that is not this one.</summary>
        Invalid,

        /// <summary>A valid ticket, issued to a different signed-in user.</summary>
        WrongSubject,

        /// <summary>The submitted <c>scope</c> is not the one the page was rendered for.</summary>
        ScopeChanged,

        /// <summary>Some other parameter of the request was changed between the two legs.</summary>
        RequestChanged,
    }

    /// <summary>
    /// Seals the request the consent page is being rendered for.
    /// </summary>
    /// <param name="protector">
    /// Must be created with <see cref="Purpose"/> — see
    /// <see cref="CreateProtector(IDataProtectionProvider)"/>.
    /// </param>
    /// <param name="subject">The signed-in user's identifier, so a ticket is not transferable.</param>
    /// <param name="parameters">
    /// The authorization request's parameters, exactly as they will be re-posted by the form.
    /// </param>
    public static string Issue(
        IDataProtector protector,
        string subject,
        IEnumerable<KeyValuePair<string, string>> parameters,
        DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(protector);
        ArgumentException.ThrowIfNullOrEmpty(subject);

        var payload = Canonicalize(subject, parameters);

        return protector.ToTimeLimitedDataProtector().Protect(payload, now + Lifetime);
    }

    /// <summary>
    /// Unseals a ticket and checks it against the request that was actually submitted.
    /// </summary>
    /// <param name="scopes">
    /// On success, the scopes the page was rendered for — read out of the ticket, not off the
    /// form. Empty on refusal.
    /// </param>
    public static Refusal Redeem(
        IDataProtector protector,
        string? ticket,
        string subject,
        IEnumerable<KeyValuePair<string, string>> parameters,
        out string[] scopes)
    {
        ArgumentNullException.ThrowIfNull(protector);

        scopes = [];

        if (string.IsNullOrWhiteSpace(ticket)) return Refusal.Missing;

        string sealedPayload;
        try
        {
            // Unprotect answers for the signature, the key ring and the expiry in one call:
            // a tampered, foreign-purposed, stale or unknown-key ticket all throw.
            sealedPayload = protector.ToTimeLimitedDataProtector().Unprotect(ticket);
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return Refusal.Invalid;
        }

        var submitted = Canonicalize(subject, parameters);

        if (string.Equals(sealedPayload, submitted, StringComparison.Ordinal))
        {
            scopes = ScopesOf(parameters);
            return Refusal.None;
        }

        // Past here the ticket is genuine and something differs. Which something is worth
        // saying: a changed scope is the attack this exists for, and everything else is
        // either a changed delivery or redemption parameter or a different user's page.
        var sealedFields = Parse(sealedPayload);
        var submittedFields = Parse(submitted);

        if (!string.Equals(
                sealedFields.GetValueOrDefault(SubjectKey),
                submittedFields.GetValueOrDefault(SubjectKey),
                StringComparison.Ordinal))
        {
            return Refusal.WrongSubject;
        }

        if (!string.Equals(
                sealedFields.GetValueOrDefault("scope"),
                submittedFields.GetValueOrDefault("scope"),
                StringComparison.Ordinal))
        {
            return Refusal.ScopeChanged;
        }

        return Refusal.RequestChanged;
    }

    public static IDataProtector CreateProtector(IDataProtectionProvider provider) =>
        provider.CreateProtector(Purpose);

    /// <summary>
    /// The parameters that belong in a ticket and on the form: everything the authorization
    /// request arrived with, and nothing this server added to the page.
    /// </summary>
    public static IEnumerable<KeyValuePair<string, string>> RequestParameters(
        IEnumerable<KeyValuePair<string, string>> parameters) =>
        parameters.Where(parameter => !NotPartOfTheRequest.Contains(parameter.Key, StringComparer.Ordinal));

    /// <summary>
    /// Reserved key for the subject inside the canonical form. A colon makes it impossible to
    /// collide with a real OAuth parameter name, which cannot contain one.
    /// </summary>
    private const string SubjectKey = "sub:bound";

    /// <summary>
    /// The canonical form, which is the whole of the comparison, so it has to be unambiguous
    /// in both directions.
    ///
    /// <list type="bullet">
    /// <item><description>
    /// <b>Length-prefixed</b>, not separator-delimited. <c>a=1&amp;b=2</c> and a single
    /// parameter <c>a</c> whose value is <c>1&amp;b=2</c> are different requests and must not
    /// canonicalize alike; with lengths in front there is no string a value can contain that
    /// forges a boundary.
    /// </description></item>
    /// <item><description>
    /// <b>Sorted</b> by name then value, ordinally, so the order the browser happens to submit
    /// fields in cannot refuse a legitimate answer. Duplicates are kept rather than collapsed:
    /// a request carrying <c>scope</c> twice is a different request from one carrying it once,
    /// and deciding which wins is OpenIddict's business, not this comparison's.
    /// </description></item>
    /// <item><description>
    /// The <b>subject</b> is sealed in alongside, under a key no OAuth parameter can have, so
    /// one user's page cannot be answered in another user's session.
    /// </description></item>
    /// </list>
    /// </summary>
    private static string Canonicalize(
        string subject, IEnumerable<KeyValuePair<string, string>> parameters)
    {
        var fields = RequestParameters(parameters)
            .Select(parameter => (parameter.Key, Value: parameter.Value ?? string.Empty))
            .Append((Key: SubjectKey, Value: subject))
            .OrderBy(field => field.Key, StringComparer.Ordinal)
            .ThenBy(field => field.Value, StringComparer.Ordinal);

        var builder = new StringBuilder();

        foreach (var (key, value) in fields)
        {
            builder.Append(key.Length).Append(':').Append(key)
                   .Append(value.Length).Append(':').Append(value);
        }

        return builder.ToString();
    }

    /// <summary>
    /// Reads a canonical string back, for the sole purpose of saying which parameter differed.
    /// The comparison itself is done on the whole string — this is diagnosis, not validation,
    /// and a duplicated name is collapsed here where it is kept there.
    /// </summary>
    private static Dictionary<string, string> Parse(string canonical)
    {
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        var position = 0;

        while (position < canonical.Length)
        {
            if (!TryReadField(canonical, ref position, out var key)) break;
            if (!TryReadField(canonical, ref position, out var value)) break;
            fields[key] = value;
        }

        return fields;

        static bool TryReadField(string canonical, ref int position, out string field)
        {
            field = string.Empty;

            var colon = canonical.IndexOf(':', position);
            if (colon < 0) return false;

            if (!int.TryParse(
                    canonical.AsSpan(position, colon - position), out var length) || length < 0)
            {
                return false;
            }

            var start = colon + 1;
            if (start + length > canonical.Length) return false;

            field = canonical.Substring(start, length);
            position = start + length;
            return true;
        }
    }

    /// <summary>
    /// The <c>scope</c> parameter, split the way OpenIddict splits it. Read from the submitted
    /// parameters only after they have been proved identical to the ticket's, so this is the
    /// set the page was rendered for by construction.
    /// </summary>
    private static string[] ScopesOf(IEnumerable<KeyValuePair<string, string>> parameters) =>
        parameters
            .Where(parameter => string.Equals(parameter.Key, "scope", StringComparison.Ordinal))
            .SelectMany(parameter => (parameter.Value ?? string.Empty)
                .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Distinct(StringComparer.Ordinal)
            .ToArray();
}
