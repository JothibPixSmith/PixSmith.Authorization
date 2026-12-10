using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.Infrastructure.OpenIddict;

/// <summary>
/// Refuses an authorization request whose response mode is not on the client's allowlist
/// (CR-23 / ASVS 5.0 10.4.12). See <see cref="ResponseModePolicy"/> for where the allowlist
/// lives and why it is not an OpenIddict permission.
///
/// <para>
/// Registered at a late order so the client has already been resolved and its redirect URI
/// validated — the allowlist is per client, so there is nothing to check before that.
/// </para>
///
/// <para>
/// The refusal is <b>not</b> delivered through the mode being refused, and that falls out of
/// how OpenIddict answers a rejected request rather than from anything here: an error raised
/// from <c>ValidateAuthorizationRequestContext.Reject</c> is written as a direct <c>400</c>
/// with an <c>{"error":…}</c> body, not redirected to the client at all. Measured on 7.5.0,
/// with a control run: refusing <c>response_mode=form_post</c> answers 400 either way, so
/// rewriting <c>context.Request.ResponseMode</c> onto a permitted mode first — which an
/// earlier draft of this did, with a comment explaining why it was load-bearing — changed
/// nothing and was removed. Worth knowing because the stricter behaviour is the one that is
/// not obvious: nothing reaches the client, so there is no auto-submitting form POST and no
/// fragment, and no <c>state</c> either.
/// </para>
///
/// <para>
/// If a future OpenIddict version starts redirecting validation errors, this becomes live
/// again: the channel would then be picked from the attacker-chosen <c>response_mode</c>, and
/// a refused <c>form_post</c> would be answered by a form POST to the client — the exact
/// behaviour the client declared it does not use, delivered by the control that exists to
/// prevent it. <c>ResponseModeTests.The_refusal_is_not_delivered_through_the_refused_mode</c>
/// is what notices.
/// </para>
/// </summary>
public sealed class ResponseModeEnforcement(
    IOpenIddictApplicationManager applications,
    ILogger<ResponseModeEnforcement> logger)
    : IOpenIddictServerHandler<OpenIddictServerEvents.ValidateAuthorizationRequestContext>
{
    public async ValueTask HandleAsync(OpenIddictServerEvents.ValidateAuthorizationRequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        if (string.IsNullOrEmpty(context.ClientId)) return;

        var application = await applications.FindByClientIdAsync(context.ClientId);
        if (application is null) return;   // OpenIddict's own handlers answer for an unknown client.

        var allowlist = ResponseModePolicy.Read(await applications.GetPropertiesAsync(application));
        if (allowlist is null) return;     // No allowlist stored: unrestricted. See ResponseModePolicy.Read.

        var effective = ResponseModePolicy.EffectiveMode(
            context.Request.ResponseMode, context.Request.ResponseType);

        if (ResponseModePolicy.IsAllowed(allowlist, effective)) return;

        logger.LogWarning(
            "Authorization request for {ClientId} asked for response_mode '{Requested}' "
            + "(effective '{Effective}'); the client allows {Allowed}.",
            context.ClientId, context.Request.ResponseMode ?? "(unset)", effective,
            string.Join(", ", allowlist));

        context.Reject(
            error: Errors.InvalidRequest,
            description:
                $"The response_mode '{effective}' is not permitted for this client. "
                + $"Permitted: {string.Join(", ", allowlist)}.",
            uri: null);
    }
}
