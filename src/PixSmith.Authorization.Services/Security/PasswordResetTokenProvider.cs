using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace PixSmith.Authorization.Services.Security;

/// <summary>
/// How long a password-reset link stays usable, and under what data-protection purpose its
/// tokens are issued.
/// <para>
/// Identity's default is one day, because nothing configured otherwise. A reset link is a
/// bearer credential that arrives by email and then sits in a mailbox, a mail archive, a
/// forwarded thread or a shared machine's browser history, so a day is a long time for it to
/// keep working (ASVS 5.0 6.4.1; the OWASP Forgot Password Cheat Sheet says the same).
/// </para>
/// <para>
/// This is deliberately <em>not</em> <see cref="DataProtectionTokenProviderOptions"/> itself.
/// That one is shared with email confirmation, which is generated in the same codebase
/// (<c>LoginController.ReconfirmEmailAsync</c>, <c>AccountService.RegisterAsync</c>) and
/// reasonably lives longer — somebody can quite fairly confirm an address the next morning. A
/// separate options type is what lets the two have different lifetimes.
/// </para>
/// </summary>
public sealed class PasswordResetTokenProviderOptions : DataProtectionTokenProviderOptions
{
    /// <summary>The name this provider is registered under on <c>TokenOptions</c>.</summary>
    public const string ProviderName = "PasswordReset";

    public const string SettingKey = "Identity:PasswordResetTokenSeconds";

    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromMinutes(30);

    /// <summary>
    /// Anything longer than this is refused at startup rather than honoured. A reset lifetime
    /// measured in days is almost certainly a units mistake, and the failure mode of accepting
    /// one is silent: nothing looks wrong until a leaked link still works a week later.
    /// </summary>
    public static readonly TimeSpan MaximumLifetime = TimeSpan.FromHours(24);

    public PasswordResetTokenProviderOptions()
    {
        // The data-protection purpose string. Distinct from the default provider's
        // "DataProtectorTokenProvider", so a token minted for email confirmation or two-factor
        // cannot be presented as a password reset, or the other way round: the protector keyed
        // under one purpose cannot unprotect a payload sealed under another.
        //
        // One consequence worth knowing: reset links issued before this provider existed were
        // sealed under the default purpose and stop validating. They answer with the same
        // "Invalid or expired reset request." as any other dead token, and the fix is to ask
        // for another link.
        Name = "PasswordResetDataProtectorTokenProvider";

        TokenLifespan = DefaultLifetime;
    }

    /// <summary>
    /// Reads <c>Identity:PasswordResetTokenSeconds</c>, falling back to
    /// <see cref="DefaultLifetime"/> when it is absent.
    /// </summary>
    /// <remarks>
    /// Called from <c>AddInfrastructure</c> while the host is being built, so a bad value stops
    /// startup instead of being discovered the first time somebody forgets their password. The
    /// value is read here rather than bound straight onto the options because options are
    /// configured lazily: a throw inside a <c>Configure</c> callback would surface on first use
    /// and look like a reset bug rather than a configuration error.
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    /// The value is not a whole number, is zero or negative, or exceeds
    /// <see cref="MaximumLifetime"/>.
    /// </exception>
    public static TimeSpan ReadLifetime(IConfiguration configuration)
    {
        var raw = configuration[SettingKey];

        if (string.IsNullOrWhiteSpace(raw))
        {
            return DefaultLifetime;
        }

        if (!int.TryParse(raw.Trim(), out var seconds))
        {
            throw new InvalidOperationException(
                $"{SettingKey} is '{raw}', which is not a whole number of seconds. "
                + $"Remove it to use the default of {DefaultLifetime.TotalMinutes:0} minutes.");
        }

        if (seconds <= 0)
        {
            throw new InvalidOperationException(
                $"{SettingKey} is {seconds}. A password-reset token must have a positive "
                + "lifetime; a zero or negative one would refuse every reset link the moment "
                + $"it was sent. Remove it to use the default of "
                + $"{DefaultLifetime.TotalMinutes:0} minutes.");
        }

        var lifetime = TimeSpan.FromSeconds(seconds);

        if (lifetime > MaximumLifetime)
        {
            throw new InvalidOperationException(
                $"{SettingKey} is {seconds} seconds ({lifetime.TotalHours:0.#} hours), longer "
                + $"than the {MaximumLifetime.TotalHours:0} hours this server will accept. A "
                + "reset link is a bearer credential delivered by email; see ASVS 5.0 6.4.1. "
                + $"The default is {DefaultLifetime.TotalMinutes:0} minutes.");
        }

        return lifetime;
    }
}

/// <summary>
/// The password-reset token provider: <see cref="DataProtectorTokenProvider{TUser}"/> in every
/// respect except that it takes its lifetime and purpose from
/// <see cref="PasswordResetTokenProviderOptions"/> rather than from the options every other
/// token provider shares.
/// <para>
/// Nothing else changes about reset tokens. They are still bound to the user's security stamp,
/// so they still stop working the moment the password changes or the stamp is rotated — which
/// is what makes a reset link single-use, and is independent of its lifetime.
/// </para>
/// </summary>
public sealed class PasswordResetTokenProvider<TUser> : DataProtectorTokenProvider<TUser>
    where TUser : class
{
    public PasswordResetTokenProvider(
        IDataProtectionProvider dataProtectionProvider,
        IOptions<PasswordResetTokenProviderOptions> options,
        ILogger<DataProtectorTokenProvider<TUser>> logger)
        // IOptions<T> is covariant, so the derived options satisfy the base constructor
        // without an adapter — this is the whole mechanism.
        : base(dataProtectionProvider, options, logger)
    {
    }
}
