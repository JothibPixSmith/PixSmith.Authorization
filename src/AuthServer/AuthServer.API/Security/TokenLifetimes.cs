using OpenIddict.Server;

namespace PixSmith.Authorization.API.Security;

/// <summary>
/// CR-22: how long an access token and an authorization code stay usable.
///
/// <para>
/// Both are left at OpenIddict's own defaults — one hour and five minutes — unless configured,
/// and that is what production should run. The reason to configure them at all is that neither
/// can be waited out inside a test run: a check that an expired access token is refused, or
/// that a stale authorization code cannot be redeemed, otherwise means sitting on the clock for
/// an hour. The staging stack sets both to a handful of seconds (see
/// <c>STAGING_ACCESS_TOKEN_SECONDS</c> / <c>STAGING_AUTH_CODE_SECONDS</c> in
/// <c>staging/start.sh</c>); nothing sets them in production.
/// </para>
///
/// <para>
/// An access token here is a signed JWT validated against the published key with no storage
/// lookup, so its lifetime is exactly the window in which a stolen one keeps working and
/// revocation cannot close it. That is why the lifetime is capped rather than taken on trust:
/// a configuration typo that lengthened it would weaken the server silently, and an unbounded
/// value is not a staging convenience but a different security posture.
/// </para>
///
/// <para>
/// A non-positive value is refused rather than treated as "unset", because OpenIddict reads a
/// <c>null</c> lifetime as "never expires" — the exact opposite of what somebody writing 0
/// means. Unset the key for the default instead.
/// </para>
/// </summary>
public static class TokenLifetimes
{
    public const string SectionName = "Tokens";

    /// <summary>
    /// 24 hours. Longer than this and a leaked access token outlives any plausible response to
    /// the leak, since nothing is consulted when one is validated.
    /// </summary>
    public const int AccessTokenMaxSeconds = 86_400;

    /// <summary>
    /// 10 minutes — the maximum RFC 6749 §4.1.2 allows for an authorization code, which it
    /// also says should be short-lived and single-use. OpenIddict's default is five minutes.
    /// </summary>
    public const int AuthorizationCodeMaxSeconds = 600;

    public static void Configure(OpenIddictServerBuilder options, IConfiguration configuration)
    {
        var section = configuration.GetSection(SectionName);

        var access = Read(section, "AccessTokenSeconds", AccessTokenMaxSeconds);
        if (access is not null)
        {
            options.SetAccessTokenLifetime(TimeSpan.FromSeconds(access.Value));
        }

        var code = Read(section, "AuthorizationCodeSeconds", AuthorizationCodeMaxSeconds);
        if (code is not null)
        {
            options.SetAuthorizationCodeLifetime(TimeSpan.FromSeconds(code.Value));
        }
    }

    /// <summary>
    /// Whether either lifetime is configured at all. Used by the startup log: the options
    /// themselves carry a TimeSpan either way and cannot say where it came from, and "this
    /// server is not running production lifetimes" is the part worth saying out loud.
    /// </summary>
    public static bool AnyConfigured(IConfiguration configuration)
    {
        var section = configuration.GetSection(SectionName);

        return !string.IsNullOrWhiteSpace(section["AccessTokenSeconds"])
            || !string.IsNullOrWhiteSpace(section["AuthorizationCodeSeconds"]);
    }

    private static int? Read(IConfigurationSection section, string key, int max)
    {
        var raw = section[key];

        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        if (!int.TryParse(raw, out var seconds))
        {
            throw new InvalidOperationException(
                $"{SectionName}:{key} is '{raw}', which is not a whole number of seconds. " +
                $"Remove the key to use OpenIddict's default lifetime.");
        }

        if (seconds <= 0)
        {
            throw new InvalidOperationException(
                $"{SectionName}:{key} is {seconds}. It must be greater than zero: a zero or " +
                "negative lifetime is not 'unset' — remove the key for the default lifetime.");
        }

        if (seconds > max)
        {
            throw new InvalidOperationException(
                $"{SectionName}:{key} is {seconds}s, over the {max}s ceiling. " +
                "Shortening these lifetimes is a test convenience; lengthening them changes " +
                "the server's security posture, so it is refused rather than configured by " +
                "accident. Remove the key to use OpenIddict's default lifetime.");
        }

        return seconds;
    }
}
