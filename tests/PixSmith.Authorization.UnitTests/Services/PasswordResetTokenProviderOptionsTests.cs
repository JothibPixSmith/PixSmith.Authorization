using Microsoft.Extensions.Configuration;
using PixSmith.Authorization.Services.Security;
using Xunit;

namespace PixSmith.Authorization.UnitTests.Services;

/// <summary>
/// CR-17: a password-reset link must have a short, configurable lifetime, and a misconfigured
/// one must stop the server rather than be honoured.
///
/// <para>
/// The validation is worth testing on its own because of what the failure modes look like. Too
/// long is silent — nothing appears wrong until a leaked link still works days later — and too
/// short is silent in the other direction: every reset answers "Invalid or expired reset
/// request.", which is the same thing a forged token gets, so it reads as a reset bug rather
/// than a configuration error. Neither announces itself, so both are refused up front.
/// </para>
/// </summary>
public sealed class PasswordResetTokenProviderOptionsTests
{
    private static IConfiguration Config(string? value) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                [PasswordResetTokenProviderOptions.SettingKey] = value,
            })
            .Build();

    [Fact]
    public void The_default_is_thirty_minutes_not_identitys_day()
    {
        // The finding itself: Identity's DataProtectionTokenProviderOptions defaults to one day
        // and nothing configured otherwise, so an unconfigured server must not land back there.
        Assert.Equal(TimeSpan.FromMinutes(30), PasswordResetTokenProviderOptions.DefaultLifetime);
        Assert.Equal(
            TimeSpan.FromMinutes(30),
            new PasswordResetTokenProviderOptions().TokenLifespan);
    }

    [Fact]
    public void The_purpose_string_is_its_own_so_tokens_cannot_be_crossed()
    {
        // Distinct from the default provider's "DataProtectorTokenProvider": a payload sealed
        // under one purpose cannot be unprotected under another, so an email-confirmation or
        // two-factor token cannot be presented as a password reset.
        Assert.Equal(
            "PasswordResetDataProtectorTokenProvider",
            new PasswordResetTokenProviderOptions().Name);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void An_absent_setting_falls_back_to_the_default(string? value)
    {
        Assert.Equal(
            PasswordResetTokenProviderOptions.DefaultLifetime,
            PasswordResetTokenProviderOptions.ReadLifetime(Config(value)));
    }

    [Theory]
    [InlineData("60", 60)]
    [InlineData("900", 900)]
    [InlineData(" 1800 ", 1800)]
    [InlineData("86400", 86400)]   // exactly 24 hours: the boundary is inclusive
    public void A_whole_number_of_seconds_is_honoured(string value, int expectedSeconds)
    {
        Assert.Equal(
            TimeSpan.FromSeconds(expectedSeconds),
            PasswordResetTokenProviderOptions.ReadLifetime(Config(value)));
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("-3600")]
    public void A_zero_or_negative_lifetime_is_refused(string value)
    {
        var error = Assert.Throws<InvalidOperationException>(
            () => PasswordResetTokenProviderOptions.ReadLifetime(Config(value)));

        Assert.Contains(PasswordResetTokenProviderOptions.SettingKey, error.Message);
        Assert.Contains("positive", error.Message);
    }

    [Theory]
    [InlineData("86401")]          // one second over
    [InlineData("604800")]         // a week — the shape of a units mistake
    public void A_lifetime_over_twenty_four_hours_is_refused(string value)
    {
        var error = Assert.Throws<InvalidOperationException>(
            () => PasswordResetTokenProviderOptions.ReadLifetime(Config(value)));

        Assert.Contains(PasswordResetTokenProviderOptions.SettingKey, error.Message);
        Assert.Contains("24 hours", error.Message);
    }

    [Theory]
    [InlineData("thirty")]
    [InlineData("30m")]
    [InlineData("1800.5")]
    [InlineData("00:30:00")]       // the TimeSpan spelling someone will reach for
    public void A_value_that_is_not_a_whole_number_of_seconds_is_refused(string value)
    {
        var error = Assert.Throws<InvalidOperationException>(
            () => PasswordResetTokenProviderOptions.ReadLifetime(Config(value)));

        Assert.Contains("whole number of seconds", error.Message);
    }

    [Fact]
    public void The_message_says_what_to_do_about_it()
    {
        // These throw during host construction, so the message is all an operator gets.
        var error = Assert.Throws<InvalidOperationException>(
            () => PasswordResetTokenProviderOptions.ReadLifetime(Config("0")));

        Assert.Contains("30 minutes", error.Message);
    }
}
