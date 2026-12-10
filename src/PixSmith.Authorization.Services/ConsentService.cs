using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using PixSmith.Authorization.Infrastructure.OpenIddict;
using PixSmith.Authorization.Services.Interfaces;
using System.Collections.Immutable;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.Services;

/// <summary>
/// The consent half of the authorization endpoint (CR-23 / ASVS 5.0 10.7.1, 10.7.2).
///
/// <para>
/// Kept out of <c>ConnectController</c> because the same two questions — "has this user
/// already consented?" and "what exactly is being asked for?" — have to be answered on the
/// GET that shows the page and again on the POST that accepts it. Answering them in one place
/// is what stops the second leg trusting the first leg's form.
/// </para>
/// </summary>
public sealed class ConsentService(
    IOpenIddictApplicationManager applications,
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictScopeManager scopes,
    IOptions<RefreshTokenOptions> refreshTokens,
    ILogger<ConsentService> logger) : IConsentService
{
    public async Task<ConsentEvaluation> EvaluateAsync(
        string clientId,
        string subject,
        IEnumerable<string> requestedScopes,
        bool promptNone,
        bool promptConsent,
        CancellationToken ct = default)
    {
        var application = await applications.FindByClientIdAsync(clientId, ct)
            ?? throw new InvalidOperationException(
                $"The client '{clientId}' reached the consent check but is not registered. "
                + "OpenIddict validates the client before the controller runs, so this means "
                + "the application was deleted mid-request.");

        var scopeList = requestedScopes.Distinct(StringComparer.Ordinal).ToImmutableArray();
        var consentType = await applications.GetConsentTypeAsync(application, ct);

        // Any valid permanent authorization covering *at least* the requested scopes counts.
        // OpenIddict's FindAsync treats the scope argument that way: an authorization granted
        // openid+profile+email satisfies a later request for openid+profile, which is what
        // makes "ask once" hold while a client that asks for something new is asked again.
        var authorizationId = await FindStoredAuthorizationAsync(
            subject, await applications.GetIdAsync(application, ct) ?? string.Empty, scopeList, ct);

        var outcome = ConsentPolicy.Decide(
            consentType, authorizationId is not null, promptNone, promptConsent);

        var prompt = new ConsentPrompt(
            clientId,
            await applications.GetDisplayNameAsync(application, ct) is { Length: > 0 } name
                ? name
                : clientId,
            await DescribeAsync(scopeList, ct));

        if (outcome == ConsentOutcome.ConsentRequired)
        {
            logger.LogInformation(
                "Consent is required for {ClientId} (consent type {ConsentType}) but could not be "
                + "requested: the request carried prompt=none or consent is recorded externally.",
                clientId, consentType ?? ConsentPolicy.Default);
        }

        return new ConsentEvaluation(outcome, authorizationId, prompt);
    }

    public async Task<string?> GrantAsync(
        string clientId,
        string subject,
        IEnumerable<string> requestedScopes,
        CancellationToken ct = default)
    {
        var application = await applications.FindByClientIdAsync(clientId, ct)
            ?? throw new InvalidOperationException($"The client '{clientId}' is not registered.");

        var consentType = await applications.GetConsentTypeAsync(application, ct)
            ?? ConsentPolicy.Default;

        var scopeList = requestedScopes.Distinct(StringComparer.Ordinal).ToImmutableArray();
        var applicationId = await applications.GetIdAsync(application, ct) ?? string.Empty;

        // "Ask every time" has to mean it: nothing is remembered for a systematic client, and
        // external consent is not this server's to record.
        if (!string.Equals(consentType, ConsentTypes.Explicit, StringComparison.OrdinalIgnoreCase)
            && !string.Equals(consentType, ConsentTypes.Implicit, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        // An existing authorization is reused rather than added to, so repeated sign-ins do not
        // accumulate a row each.
        var existing = await FindStoredAuthorizationAsync(subject, applicationId, scopeList, ct);
        if (existing is not null) return existing;

        // The descriptor overload rather than the principal one: this runs before the identity
        // for the issued code exists, and the authorization is a record of what the user
        // agreed to, not of the token that will carry it.
        var descriptor = new OpenIddictAuthorizationDescriptor
        {
            ApplicationId = applicationId,
            Subject = subject,
            Status = Statuses.Valid,
            Type = AuthorizationTypes.Permanent,
            CreationDate = DateTimeOffset.UtcNow,
        };

        foreach (var scope in scopeList) descriptor.Scopes.Add(scope);

        var authorization = await authorizations.CreateAsync(descriptor, ct);

        logger.LogInformation(
            "Consent recorded for {ClientId} by subject {Subject} covering {Scopes}.",
            clientId, subject, string.Join(" ", scopeList));

        return await authorizations.GetIdAsync(authorization, ct);
    }

    private async Task<string?> FindStoredAuthorizationAsync(
        string subject, string applicationId, ImmutableArray<string> scopeList, CancellationToken ct)
    {
        if (string.IsNullOrEmpty(applicationId)) return null;

        await foreach (var authorization in authorizations.FindAsync(
            subject: subject,
            client: applicationId,
            status: Statuses.Valid,
            type: AuthorizationTypes.Permanent,
            scopes: scopeList,
            cancellationToken: ct))
        {
            var id = await authorizations.GetIdAsync(authorization, ct);
            if (!string.IsNullOrEmpty(id)) return id;
        }

        return null;
    }

    /// <summary>
    /// Turns the requested scopes into lines a user can act on. A registered scope's own
    /// display name and description win over the built-in table — see
    /// <see cref="ScopeDescriptions"/>.
    /// </summary>
    private async Task<IReadOnlyList<ScopeDescription>> DescribeAsync(
        ImmutableArray<string> scopeList, CancellationToken ct)
    {
        var lifetime = TimeSpan.FromSeconds(
            refreshTokens.Value.AbsoluteLifetimeSeconds > 0
                ? refreshTokens.Value.AbsoluteLifetimeSeconds
                : 2_592_000);

        var described = new List<ScopeDescription>(scopeList.Length);

        foreach (var scope in scopeList)
        {
            string? displayName = null, description = null;

            // offline_access and openid are not registered as scope entities, so this lookup
            // comes back empty for them and the table supplies the wording.
            if (await scopes.FindByNameAsync(scope, ct) is { } entity)
            {
                displayName = await scopes.GetDisplayNameAsync(entity, ct);
                description = await scopes.GetDescriptionAsync(entity, ct);
            }

            described.Add(ScopeDescriptions.Describe(scope, displayName, description, lifetime));
        }

        return described;
    }
}
