using PixSmith.Authorization.Services.Interfaces;

namespace PixSmith.Authorization.API.Models;

/// <summary>
/// The "Connected apps" page (CR-25 / ASVS 5.0 10.7.3, 10.4.9): everything the signed-in user
/// has let an application do, with a way to narrow it or take it back.
///
/// <para>
/// Served by the authorization server itself rather than by the Blazor admin UI, because
/// 10.7.3 asks for review and revocation "through the authorization server" — and because the
/// admin UI is an OAuth client like any other, so a page there would be one more thing holding
/// a token that can reach this data. There is deliberately no API behind this: a
/// <c>/api/account/consents</c> endpoint under <c>ApiAccess</c> would let any application
/// holding an <c>api</c> token enumerate and revoke the user's other applications.
/// </para>
/// </summary>
public sealed class ConnectedAppsModel
{
    /// <summary>One row per application, already sorted by display name.</summary>
    public IReadOnlyList<ConnectedApp> Apps { get; init; } = [];

    /// <summary>
    /// The email address the user is signed in as. The same reason the consent page carries
    /// it: a list of grants means nothing without whose grants they are.
    /// </summary>
    public string? UserName { get; init; }

    /// <summary>Confirmation of what the previous POST did, carried across the redirect.</summary>
    public string? Message { get; init; }

    /// <summary>
    /// How long an access token already handed out stays good. Access tokens are self-contained
    /// JWTs validated against the signing key with no storage lookup, so revoking here stops
    /// the *next* refresh rather than the current token — and a page implying an instant
    /// cut-off would be telling the user something false about their own account. Null when
    /// the server is configured with no access-token lifetime at all.
    /// </summary>
    public TimeSpan? AccessTokenLifetime { get; init; }
}
