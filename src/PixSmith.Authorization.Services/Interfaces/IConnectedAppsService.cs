using PixSmith.Authorization.Infrastructure.OpenIddict;

namespace PixSmith.Authorization.Services.Interfaces;

/// <summary>One application the signed-in user has given access to.</summary>
/// <param name="ClientId">
/// The raw client identifier. It is shown on the page and it is the only handle the revoke
/// form carries — see <see cref="IConnectedAppsService.RevokeAsync"/> for why it is not an
/// authorization id.
/// </param>
/// <param name="DisplayName">The registered display name, falling back to the client id.</param>
/// <param name="Scopes">
/// Every scope across the user's valid authorizations for this client, in the consent page's
/// wording (<see cref="IScopeNarrator"/>).
/// </param>
/// <param name="GrantedAt">When the earliest surviving authorization was created.</param>
/// <param name="LastUsedAt">
/// The newest token entry this client holds for this user — in practice the last refresh or
/// the last code it redeemed. Null when it holds none.
/// </param>
/// <param name="HasOfflineAccess">
/// True when a valid, unexpired refresh token exists. This is the row ASVS 5.0 10.4.9 is
/// about: it is the credential that outlives the browser session.
/// </param>
/// <param name="CanNarrow">
/// True when the grant is a stored permanent one carrying optional scopes, so scopes can be
/// removed from it. An ad-hoc grant has nothing stored to rewrite and can only be revoked.
/// </param>
public sealed record ConnectedApp(
    string ClientId,
    string DisplayName,
    IReadOnlyList<ScopeDescription> Scopes,
    DateTimeOffset? GrantedAt,
    DateTimeOffset? LastUsedAt,
    bool HasOfflineAccess,
    bool CanNarrow);

/// <summary>What a revoke or a narrowing actually removed, for the audit line.</summary>
public sealed record RevokedAccess(int Authorizations, int Tokens)
{
    public static readonly RevokedAccess Nothing = new(0, 0);
}

/// <summary>
/// The user's own view of what they have authorized, and the ability to take it back
/// (CR-25 / ASVS 5.0 10.7.3, 10.4.9).
///
/// <para>
/// Consent was already stored — <c>ConsentService.GrantAsync</c> writes a permanent
/// authorization per explicit client a user accepts — and there was no way to see it. The
/// only revocation on offer was all-or-nothing, through "sign out everywhere". 10.7.3 asks
/// for review, modification and revocation *per application*, through the authorization
/// server itself, which is why this lives here and not in the Blazor admin UI.
/// </para>
/// </summary>
public interface IConnectedAppsService
{
    /// <summary>
    /// One row per client the user has a live grant with: permanent authorizations (explicit
    /// consent) and ad-hoc ones that still hold a valid refresh token.
    ///
    /// <para>
    /// The ad-hoc half is not an afterthought. A first-party or <c>systematic</c> client
    /// stores no permanent authorization, so listing only permanent ones would leave an
    /// application holding a 30-day refresh token invisible on the page whose whole purpose
    /// is to show what can still reach the account.
    /// </para>
    /// </summary>
    Task<IReadOnlyList<ConnectedApp>> ListAsync(string subject, CancellationToken ct = default);

    /// <summary>
    /// Withdraws everything this user has given this client: every authorization they hold for
    /// it, permanent and ad-hoc, then every token entry it holds for them — refresh tokens,
    /// unredeemed authorization and device codes, access-token entries.
    ///
    /// <para>
    /// <paramref name="clientId"/> is the only thing taken from the form, and it is used as a
    /// filter over <em>this subject's own</em> authorizations, never as a lookup key in its own
    /// right. An authorization id or a subject from a form would be a direct object reference:
    /// the user would be naming a row rather than naming their own app. An unknown client, or
    /// one this user never authorized, revokes nothing and is answered exactly as a success is
    /// — the page must not become a probe for which clients exist.
    /// </para>
    /// </summary>
    Task<RevokedAccess> RevokeAsync(string subject, string clientId, CancellationToken ct = default);

    /// <summary>
    /// The "modify" of 10.7.3: keeps <paramref name="keepScopes"/> and drops the rest.
    ///
    /// <para>
    /// A new permanent authorization is stored with the narrower set, then the previous
    /// authorizations <em>and their tokens</em> are revoked. Revoking the tokens is the point:
    /// a refresh token minted under the wider grant would otherwise go on being redeemed for
    /// access tokens carrying the scopes the user just removed, so the narrowing would be a
    /// label change. The next request for a removed scope then shows the consent page again,
    /// because <c>FindAsync</c> matches an authorization only when it covers at least what is
    /// asked for.
    /// </para>
    /// </summary>
    Task<RevokedAccess> NarrowAsync(
        string subject, string clientId, IEnumerable<string> keepScopes,
        CancellationToken ct = default);
}
