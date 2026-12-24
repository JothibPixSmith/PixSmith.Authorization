using PixSmith.Authorization.Infrastructure.OpenIddict;

namespace PixSmith.Authorization.Services.Interfaces;

/// <summary>
/// Turns raw scope strings into the lines a user reads (ASVS 5.0 10.7.2).
///
/// <para>
/// Extracted from <c>ConsentService</c> for CR-25, because the connected-apps page has to say
/// what an application was granted in the *same* words the consent page asked for it. Two
/// copies of this lookup would be two wordings, and a user comparing "Stay signed in when you
/// are not here" against "offline_access" has no way to tell whether they are the same thing.
/// </para>
/// </summary>
public interface IScopeNarrator
{
    Task<IReadOnlyList<ScopeDescription>> DescribeAsync(
        IEnumerable<string> scopes, CancellationToken ct = default);
}
