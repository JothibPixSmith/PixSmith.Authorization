using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using PixSmith.Authorization.Infrastructure.OpenIddict;
using PixSmith.Authorization.Services.Interfaces;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.Services;

/// <inheritdoc cref="IConnectedAppsService"/>
public sealed class ConnectedAppsService(
    IOpenIddictApplicationManager applications,
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictTokenManager tokens,
    IScopeNarrator narrator,
    TimeProvider clock,
    ILogger<ConnectedAppsService> logger) : IConnectedAppsService
{
    public async Task<IReadOnlyList<ConnectedApp>> ListAsync(
        string subject, CancellationToken ct = default)
    {
        if (string.IsNullOrEmpty(subject)) return [];

        var (offlineByApplication, lastUsedByApplication, refreshedAuthorizations) =
            await SurveyTokensAsync(subject, ct);

        var rows = new Dictionary<string, Row>(StringComparer.Ordinal);

        foreach (var authorization in await CollectAsync(authorizations.FindBySubjectAsync(subject, ct)))
        {
            if (!Is(await authorizations.GetStatusAsync(authorization, ct), Statuses.Valid)) continue;

            var applicationId = await authorizations.GetApplicationIdAsync(authorization, ct);
            if (string.IsNullOrEmpty(applicationId)) continue;

            var permanent = Is(
                await authorizations.GetTypeAsync(authorization, ct), AuthorizationTypes.Permanent);

            // An ad-hoc authorization is one request's worth of access and is normally spent
            // the moment its code is redeemed. It earns a row only while a refresh token still
            // hangs off it — that token is live access to the account, and a page that omits it
            // is exactly the blind spot 10.4.9 is about.
            if (!permanent)
            {
                var id = await authorizations.GetIdAsync(authorization, ct);
                if (id is null || !refreshedAuthorizations.Contains(id)) continue;
            }

            if (!rows.TryGetValue(applicationId, out var row))
                rows[applicationId] = row = new Row();

            row.Permanent |= permanent;

            var created = await authorizations.GetCreationDateAsync(authorization, ct);
            if (created is not null && (row.GrantedAt is null || created < row.GrantedAt))
                row.GrantedAt = created;

            foreach (var scope in await authorizations.GetScopesAsync(authorization, ct))
                if (!string.IsNullOrEmpty(scope)) row.Scopes.Add(scope);
        }

        var connected = new List<ConnectedApp>(rows.Count);

        foreach (var (applicationId, row) in rows)
        {
            // The application may have been deleted since the grant was made. There is nothing
            // to show and nothing left to revoke through it, so it is dropped rather than
            // rendered as a blank name the user cannot act on.
            if (await applications.FindByIdAsync(applicationId, ct) is not { } application) continue;

            var clientId = await applications.GetClientIdAsync(application, ct);
            if (string.IsNullOrEmpty(clientId)) continue;

            // Sorted, with openid first: the set is accumulated from a HashSet across
            // possibly several authorizations, and a list whose order changes between page
            // loads is one a user cannot scan.
            var scopes = row.Scopes
                .OrderBy(IsOptional)
                .ThenBy(scope => scope, StringComparer.Ordinal)
                .ToArray();

            connected.Add(new ConnectedApp(
                ClientId: clientId,
                DisplayName: await applications.GetDisplayNameAsync(application, ct) is { Length: > 0 } name
                    ? name
                    : clientId,
                Scopes: await narrator.DescribeAsync(scopes, ct),
                GrantedAt: row.GrantedAt,
                LastUsedAt: lastUsedByApplication.TryGetValue(applicationId, out var used) ? used : null,
                HasOfflineAccess: offlineByApplication.Contains(applicationId),
                CanNarrow: row.Permanent && scopes.Any(IsOptional)));
        }

        return [.. connected.OrderBy(app => app.DisplayName, StringComparer.CurrentCultureIgnoreCase)];
    }

    public async Task<RevokedAccess> RevokeAsync(
        string subject, string clientId, CancellationToken ct = default)
    {
        var applicationId = await ResolveAsync(clientId, ct);
        if (applicationId is null) return RevokedAccess.Nothing;

        var revoked = await RevokeAsync(subject, applicationId, keep: null, ct);

        logger.LogInformation(
            "Revoked {Authorizations} authorization(s) and {Tokens} token(s) held by {ClientId} "
            + "for subject {Subject}.",
            revoked.Authorizations, revoked.Tokens, clientId, subject);

        return revoked;
    }

    public async Task<RevokedAccess> NarrowAsync(
        string subject, string clientId, IEnumerable<string> keepScopes,
        CancellationToken ct = default)
    {
        var applicationId = await ResolveAsync(clientId, ct);
        if (applicationId is null) return RevokedAccess.Nothing;

        var requested = new HashSet<string>(keepScopes, StringComparer.Ordinal);
        var granted = new List<string>();
        var permanent = false;

        foreach (var authorization in await CollectAsync(authorizations.FindBySubjectAsync(subject, ct)))
        {
            if (!Is(await authorizations.GetStatusAsync(authorization, ct), Statuses.Valid)) continue;
            if (await authorizations.GetApplicationIdAsync(authorization, ct) != applicationId) continue;
            if (!Is(await authorizations.GetTypeAsync(authorization, ct), AuthorizationTypes.Permanent))
                continue;

            permanent = true;
            foreach (var scope in await authorizations.GetScopesAsync(authorization, ct))
                if (!string.IsNullOrEmpty(scope) && !granted.Contains(scope, StringComparer.Ordinal))
                    granted.Add(scope);
        }

        // Nothing stored to rewrite: an ad-hoc grant can only be revoked. Answered as a no-op
        // rather than an error, for the same reason an unknown client is.
        if (!permanent) return RevokedAccess.Nothing;

        // The submitted list is a filter over what was actually granted, never a source of
        // scopes: a form naming a scope the user never consented to must not widen anything.
        // openid is kept whatever the form says — it is what identifies the user to the
        // application, and dropping it alone is "revoke" spelled confusingly.
        var keep = granted.Where(scope => !IsOptional(scope) || requested.Contains(scope)).ToArray();

        if (keep.Length == granted.Count) return RevokedAccess.Nothing;

        if (keep.Length == 0)
        {
            // Everything was removed, openid included — only reachable when the grant never
            // had openid in it. That is a revocation, and doing it as one avoids storing an
            // authorization that grants nothing.
            return await RevokeAsync(subject, clientId, ct);
        }

        // Created before the old grant is withdrawn, so the application keeps working across
        // the change; the old authorizations are collected above, so the sweep below cannot
        // catch this one.
        var descriptor = new OpenIddictAuthorizationDescriptor
        {
            ApplicationId = applicationId,
            Subject = subject,
            Status = Statuses.Valid,
            Type = AuthorizationTypes.Permanent,
            CreationDate = clock.GetUtcNow(),
        };

        foreach (var scope in keep) descriptor.Scopes.Add(scope);

        var replacement = await authorizations.CreateAsync(descriptor, ct);
        var replacementId = await authorizations.GetIdAsync(replacement, ct);

        var revoked = await RevokeAsync(subject, applicationId, keep: replacementId, ct);

        logger.LogInformation(
            "Narrowed {ClientId} for subject {Subject} to {Scopes}; withdrew {Authorizations} "
            + "authorization(s) and {Tokens} token(s) covering the wider grant.",
            clientId, subject, string.Join(" ", keep), revoked.Authorizations, revoked.Tokens);

        return revoked;
    }

    /// <summary>
    /// The per-client half of <c>TokenRevocation.RevokeAllForUserAsync</c>, and deliberately
    /// its twin: authorizations first, then tokens. A refresh already in flight validates both,
    /// so withdrawing the authorization first means a request that slips past the token sweep
    /// is still refused rather than minting a token against a consent being withdrawn.
    ///
    /// <para>
    /// It is a second copy rather than a call into that class because <c>TokenRevocation</c>
    /// lives in the API project and the dependency only runs the other way. The ordering above
    /// is the part that must not drift; if a third caller appears, move it down here.
    /// </para>
    /// </summary>
    /// <param name="keep">
    /// An authorization to leave alone, with its tokens — the replacement written by
    /// <see cref="NarrowAsync"/>. Null when everything goes.
    /// </param>
    private async Task<RevokedAccess> RevokeAsync(
        string subject, string applicationId, string? keep, CancellationToken ct)
    {
        var authorizationCount = 0;

        foreach (var authorization in await CollectAsync(authorizations.FindBySubjectAsync(subject, ct)))
        {
            if (await authorizations.GetApplicationIdAsync(authorization, ct) != applicationId) continue;
            if (keep is not null && await authorizations.GetIdAsync(authorization, ct) == keep) continue;

            if (await authorizations.TryRevokeAsync(authorization, ct)) authorizationCount++;
        }

        // Measured with a control run: short-circuiting this loop entirely leaves every test
        // passing, because OpenIddict validates the authorization a refresh token hangs off
        // when the token is redeemed, so withdrawing the authorization above already refuses
        // it. The sweep stays for two reasons — it is what makes this the same operation as
        // TokenRevocation rather than a near-copy that drifts, and the authorization-first
        // ordering is only a *guarantee* if the thing it guards is actually done.
        var tokenCount = 0;

        foreach (var token in await CollectAsync(tokens.FindBySubjectAsync(subject, ct)))
        {
            if (await tokens.GetApplicationIdAsync(token, ct) != applicationId) continue;
            if (keep is not null && await tokens.GetAuthorizationIdAsync(token, ct) == keep) continue;

            if (await tokens.TryRevokeAsync(token, ct)) tokenCount++;
        }

        return new RevokedAccess(authorizationCount, tokenCount);
    }

    /// <summary>
    /// Resolves the client id the form carried to the application's storage id, or null when
    /// no such client exists. Null is answered exactly as "nothing to revoke" is, so the page
    /// cannot be used to find out which client identifiers are registered.
    /// </summary>
    private async Task<string?> ResolveAsync(string clientId, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(clientId)) return null;

        if (await applications.FindByClientIdAsync(clientId, ct) is not { } application) return null;

        var applicationId = await applications.GetIdAsync(application, ct);
        return string.IsNullOrEmpty(applicationId) ? null : applicationId;
    }

    /// <summary>
    /// One pass over the user's token entries, since each of the three answers it gives needs
    /// the whole set: which clients hold live offline access, when each client last obtained
    /// anything, and which ad-hoc authorizations are still alive through a refresh token.
    /// </summary>
    private async Task<(HashSet<string> Offline,
                        Dictionary<string, DateTimeOffset> LastUsed,
                        HashSet<string> Refreshed)> SurveyTokensAsync(
        string subject, CancellationToken ct)
    {
        var offline = new HashSet<string>(StringComparer.Ordinal);
        var lastUsed = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal);
        var refreshed = new HashSet<string>(StringComparer.Ordinal);
        var now = clock.GetUtcNow();

        foreach (var token in await CollectAsync(tokens.FindBySubjectAsync(subject, ct)))
        {
            var applicationId = await tokens.GetApplicationIdAsync(token, ct);
            if (string.IsNullOrEmpty(applicationId)) continue;

            // Every entry counts toward "last used", revoked ones included: the question the
            // row answers is when this application last obtained something, not whether that
            // something still works.
            if (await tokens.GetCreationDateAsync(token, ct) is { } created
                && (!lastUsed.TryGetValue(applicationId, out var seen) || created > seen))
            {
                lastUsed[applicationId] = created;
            }

            // TokenTypeIdentifiers, not TokenTypeHints. A stored entry's Type is the full
            // token-type URN (urn:ietf:params:oauth:token-type:refresh_token); the short
            // `refresh_token` of TokenTypeHints is the wire value, and it is the constant that
            // comes to hand first. Measured: comparing against the hint matched nothing, so
            // every row reported no offline access and the page simply omitted the one fact
            // 10.4.9 asks it to show.
            if (!Is(await tokens.GetTypeAsync(token, ct), TokenTypeIdentifiers.RefreshToken))
                continue;
            if (!Is(await tokens.GetStatusAsync(token, ct), Statuses.Valid)) continue;

            // Expiry is checked here rather than left to redemption, because this page is read
            // long after the fact: a row claiming offline access that expired last week would
            // invite the user to revoke something that is already gone.
            if (await tokens.GetExpirationDateAsync(token, ct) is { } expires && expires <= now)
                continue;

            offline.Add(applicationId);

            if (await tokens.GetAuthorizationIdAsync(token, ct) is { Length: > 0 } authorizationId)
                refreshed.Add(authorizationId);
        }

        return (offline, lastUsed, refreshed);
    }

    /// <summary>openid is what identifies the user; everything else can be taken away on its own.</summary>
    private static bool IsOptional(string scope) =>
        !string.Equals(scope, Scopes.OpenId, StringComparison.Ordinal);

    private static bool Is(string? value, string expected) =>
        string.Equals(value, expected, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Materialises before anything is revoked: the managers share the request's DbContext and
    /// revoking saves changes, which on an open streaming result is the classic "a second
    /// operation was started on this context" failure. Same reason as in <c>TokenRevocation</c>.
    /// </summary>
    private static async Task<List<object>> CollectAsync(IAsyncEnumerable<object> source)
    {
        var items = new List<object>();
        await foreach (var item in source) items.Add(item);

        return items;
    }

    private sealed class Row
    {
        public bool Permanent;
        public DateTimeOffset? GrantedAt;
        public readonly HashSet<string> Scopes = new(StringComparer.Ordinal);
    }
}
