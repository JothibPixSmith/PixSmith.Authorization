using PixSmith.Authorization.Infrastructure.OpenIddict;

namespace PixSmith.Authorization.Services.Interfaces;

/// <summary>
/// Everything the consent page needs to be worth reading (ASVS 5.0 10.7.2): which application
/// is asking, what it is asking for in plain words, and which company the access would be in.
/// </summary>
/// <param name="ClientId">The raw client identifier, shown in small print.</param>
/// <param name="DisplayName">
/// The application's registered display name, falling back to the client id. An application
/// registered without one would otherwise produce a page asking the user to trust a blank.
/// </param>
/// <param name="Scopes">One line per requested scope, including offline_access and its lifetime.</param>
public sealed record ConsentPrompt(
    string ClientId,
    string DisplayName,
    IReadOnlyList<ScopeDescription> Scopes);

/// <param name="Outcome">What the authorization endpoint should do. See <see cref="ConsentPolicy"/>.</param>
/// <param name="AuthorizationId">
/// The stored authorization to attach to the issued code, when one was found. Null when
/// nothing is stored — including on the <see cref="ConsentOutcome.SignIn"/> path for an
/// <c>implicit</c> client, where OpenIddict creates an ad-hoc authorization itself.
/// </param>
/// <param name="Prompt">Populated whatever the outcome, so the caller can log what was asked for.</param>
public sealed record ConsentEvaluation(
    ConsentOutcome Outcome,
    string? AuthorizationId,
    ConsentPrompt Prompt);

public interface IConsentService
{
    /// <summary>
    /// Decides whether this request needs the user asked, and gathers the wording if it does.
    /// Makes no change: safe to call on both the GET and the POST leg.
    /// </summary>
    Task<ConsentEvaluation> EvaluateAsync(
        string clientId,
        string subject,
        IEnumerable<string> scopes,
        bool promptNone,
        bool promptConsent,
        CancellationToken ct = default);

    /// <summary>
    /// Records the user's acceptance, returning the authorization id to attach to the code.
    ///
    /// <para>
    /// A permanent authorization is stored only for a client whose consent type is
    /// <c>explicit</c> — that is what "ask once, then remember" is made of. For
    /// <c>systematic</c> nothing is stored, because storing it would turn "ask every time"
    /// into "ask once": the user's acceptance has to apply to this request alone, and
    /// OpenIddict creates an ad-hoc authorization for it.
    /// </para>
    /// </summary>
    Task<string?> GrantAsync(
        string clientId,
        string subject,
        IEnumerable<string> scopes,
        CancellationToken ct = default);
}
