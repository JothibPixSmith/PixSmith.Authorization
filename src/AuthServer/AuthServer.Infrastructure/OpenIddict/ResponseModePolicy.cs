using System.Collections.Immutable;
using System.Text.Json;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.Infrastructure.OpenIddict;

/// <summary>
/// CR-23 / ASVS 5.0 10.4.12: "for a given client, the authorization server only allows the
/// <c>response_mode</c> value that this client needs to use".
///
/// <para>
/// OpenIddict 7.5.0 has no per-client response-mode permission — it has response-*type*
/// permissions (<c>rst:</c>), a server-wide list of modes, and a per-client PAR requirement.
/// So the allowlist is stored in the application's <c>Properties</c> under
/// <see cref="PropertyName"/> and enforced by an authorization-request event handler
/// (<c>ResponseModeEnforcement</c>).
/// </para>
///
/// <para>
/// Why it matters with only the code flow enabled: <c>fragment</c> hands the code to whatever
/// script is running on the redirect page and leaves it in <c>document.location</c>, and
/// <c>form_post</c> turns the browser into a POST of the code to any registered URI. Neither
/// is wrong in itself; a client that was built for one of them has no business being handed
/// codes through the others, and that is the whole of this control.
/// </para>
/// </summary>
public static class ResponseModePolicy
{
    /// <summary>Stored in the OpenIddict application's Properties as a JSON array of strings.</summary>
    public const string PropertyName = "pixsmith:response_modes";

    /// <summary>
    /// The modes that may appear in an allowlist. JARM's <c>*.jwt</c> modes are deliberately
    /// absent: nothing here signs response parameters, so accepting one would register a mode
    /// the server cannot honour.
    /// </summary>
    public static readonly string[] Supported =
        [ResponseModes.Query, ResponseModes.FormPost, ResponseModes.Fragment];

    /// <summary>
    /// What a new application gets when the caller says nothing. <c>query</c> is the default
    /// response mode for the code flow, so this is "the one it was already going to use" —
    /// the point of 10.4.12 is that the other two stop being available by accident.
    /// </summary>
    public static readonly string[] DefaultModes = [ResponseModes.Query];

    /// <summary>
    /// Normalizes an allowlist from the admin API. An omitted or empty list becomes
    /// <see cref="DefaultModes"/> — <c>query</c> — and never "no restriction": an empty array
    /// is far more likely to be a serialization accident than a deliberate request, and the
    /// two plausible readings of it are "allow everything" and "allow nothing", one of which
    /// silently removes the control and the other of which leaves a client that can never
    /// sign anybody in. Neither is worth guessing at, so omission narrows.
    ///
    /// <para>
    /// An unrecognised value is refused outright rather than dropped: a caller asking for
    /// <c>form_post.jwt</c> and getting a client restricted to <c>query</c> would find out
    /// from a failing authorization request, not from the response to the registration.
    /// </para>
    /// </summary>
    public static bool TryNormalize(
        IEnumerable<string>? requested, out string[] normalized, out string? error)
    {
        var values = requested?.Where(value => !string.IsNullOrWhiteSpace(value)).ToList();

        if (values is null || values.Count == 0)
        {
            normalized = DefaultModes;
            error = null;
            return true;
        }

        var result = new List<string>();

        foreach (var value in values)
        {
            var match = Supported.FirstOrDefault(
                supported => string.Equals(supported, value.Trim(), StringComparison.OrdinalIgnoreCase));

            if (match is null)
            {
                normalized = DefaultModes;
                error =
                    $"'{value}' is not a response mode this server can grant. Use one or more of: " +
                    $"{string.Join(", ", Supported)}. Response modes that return signed parameters " +
                    "(JARM) are not supported.";
                return false;
            }

            if (!result.Contains(match)) result.Add(match);
        }

        normalized = [.. result];
        error = null;
        return true;
    }

    /// <summary>Writes the allowlist onto a descriptor, replacing whatever was there.</summary>
    public static void Apply(OpenIddictApplicationDescriptor descriptor, IEnumerable<string> modes)
    {
        descriptor.Properties[PropertyName] = JsonSerializer.SerializeToElement(modes.ToArray());
    }

    /// <summary>
    /// Reads the allowlist back. An application with no stored value is <b>unrestricted</b>,
    /// which is deliberate: silently narrowing an existing application to <c>query</c> on the
    /// first deployment of this code would break any client that had been using another mode,
    /// with an error that says nothing about why. The seeder sets the property on the
    /// applications this server owns, the admin API sets it on everything it creates, and
    /// anything left unrestricted is named in the startup log.
    /// </summary>
    public static string[]? Read(IReadOnlyDictionary<string, JsonElement>? properties)
    {
        if (properties is null || !properties.TryGetValue(PropertyName, out var value))
            return null;

        try
        {
            if (value.ValueKind is not JsonValueKind.Array) return null;

            var modes = value.EnumerateArray()
                .Where(element => element.ValueKind is JsonValueKind.String)
                .Select(element => element.GetString()!)
                .Where(mode => !string.IsNullOrWhiteSpace(mode))
                .ToArray();

            return modes.Length == 0 ? null : modes;
        }
        catch (InvalidOperationException)
        {
            // Malformed stored value: treated as "no allowlist" rather than as "nothing is
            // allowed", for the same reason as above — this property is a restriction, and a
            // corrupt restriction must not become a denial of service against the client.
            return null;
        }
    }

    /// <inheritdoc cref="Read(IReadOnlyDictionary{string, JsonElement})"/>
    public static string[]? Read(ImmutableDictionary<string, JsonElement>? properties) =>
        Read((IReadOnlyDictionary<string, JsonElement>?)properties);

    /// <summary>
    /// The mode a request will actually be answered in, which is not always the mode it asked
    /// for: <c>response_mode</c> is optional, and the default follows the response type
    /// (OAuth 2.0 Multiple Response Type Encoding Practices) — <c>query</c> for <c>code</c>,
    /// <c>fragment</c> for anything containing a token. Comparing the raw parameter against
    /// the allowlist would let every request that omits it through unchecked, which is most of
    /// them: the Blazor client and the integration suite both omit it.
    /// </summary>
    public static string EffectiveMode(string? responseMode, string? responseType)
    {
        if (!string.IsNullOrWhiteSpace(responseMode)) return responseMode.Trim();

        var types = (responseType ?? string.Empty)
            .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        return types.Any(type => type is ResponseTypes.Token or ResponseTypes.IdToken)
            ? ResponseModes.Fragment
            : ResponseModes.Query;
    }

    public static bool IsAllowed(string[]? allowlist, string effectiveMode) =>
        allowlist is null
        || allowlist.Any(mode => string.Equals(mode, effectiveMode, StringComparison.OrdinalIgnoreCase));
}
