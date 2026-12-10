using PixSmith.Authorization.Infrastructure.OpenIddict;

namespace PixSmith.Authorization.API.Models;

/// <summary>
/// The consent page (CR-23 / ASVS 5.0 10.7.1, 10.7.2). Rendered by
/// <c>ConnectController.Authorize</c> when the client's consent type calls for the user to be
/// asked, and posted back to the same URL.
///
/// <para>
/// The original authorization request's parameters are re-posted as hidden fields
/// (<see cref="Parameters"/>) so the second leg is a complete authorization request in its own
/// right: OpenIddict validates the client, the redirect URI, the response type and the
/// requested scopes against the client's permissions all over again, and the controller
/// re-runs both the consent evaluation and the company check. Nothing is carried over from
/// the first leg on trust, which is what makes a tampered form uninteresting — a user editing
/// it can only ask for less, or for something the client was already permitted.
/// </para>
/// </summary>
public sealed class ConsentModel
{
    /// <summary>The application's display name, or its client id when it has none.</summary>
    public string DisplayName { get; init; } = string.Empty;

    /// <summary>The raw client identifier, shown in small print under the name.</summary>
    public string ClientId { get; init; } = string.Empty;

    /// <summary>What is being asked for, one line each, in plain words.</summary>
    public IReadOnlyList<ScopeDescription> Scopes { get; init; } = [];

    /// <summary>
    /// The company this access would be in, when the request resolved to one. Shown because the
    /// same account can belong to several companies and the user is consenting for one of them
    /// (see docs/MULTI-TENANCY.md); null for a platform client, where no company applies.
    /// </summary>
    public string? OrganizationName { get; init; }

    /// <summary>
    /// The email address the user is signed in as. A consent page that does not say who it is
    /// consenting for is a page you cannot check before clicking.
    /// </summary>
    public string? UserName { get; init; }

    /// <summary>
    /// Every parameter of the original authorization request, re-posted verbatim so the POST
    /// is a valid authorization request. Includes <c>state</c>, which is what lets Deny return
    /// an error the client can correlate.
    /// </summary>
    public IReadOnlyList<KeyValuePair<string, string>> Parameters { get; init; } = [];
}
