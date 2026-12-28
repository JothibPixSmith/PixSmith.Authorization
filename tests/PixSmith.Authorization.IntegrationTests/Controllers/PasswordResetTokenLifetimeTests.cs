using System.Net;
using System.Net.Http.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using PixSmith.Authorization.DataContext;
using PixSmith.Authorization.Services.Security;
using Xunit;

namespace PixSmith.Authorization.IntegrationTests.Controllers;

/// <summary>
/// CR-17: a password-reset link must expire in minutes, not in a day.
///
/// <para>
/// The arithmetic and the validation are covered by
/// <c>PasswordResetTokenProviderOptionsTests</c>. These cover what a unit test cannot: that
/// Identity actually routes <c>GeneratePasswordResetTokenAsync</c> through the new provider —
/// registering one and forgetting <c>options.Tokens.PasswordResetTokenProvider</c> leaves every
/// unit test passing and every token still living a day — and that the two properties that
/// already held still hold: a link works inside its window, and dies when the password changes.
/// </para>
///
/// <para>
/// The token is taken from the email body rather than from <c>UserManager</c>, because the body
/// is what a user receives: if the link in the mail were built from a different provider than
/// the one the reset endpoint validates against, generating a token directly would hide it.
/// </para>
/// </summary>
public sealed class PasswordResetTokenLifetimeTests
{
    private const string Email = "resetta@test.local";
    private const string NewPassword = "BrandNewPassphrase99";

    private static SecurityWebApplicationFactory Factory(int? lifetimeSeconds = null) =>
        new(lifetimeSeconds is null
            ? []
            : new Dictionary<string, string?>
            {
                [PasswordResetTokenProviderOptions.SettingKey] = lifetimeSeconds.Value.ToString(),
            });

    /// <summary>
    /// Asks for a reset link and returns the token out of the email the server queued.
    /// </summary>
    private static async Task<string> RequestResetTokenAsync(
        SecurityWebApplicationFactory factory, string email)
    {
        var response = await factory.CreateApiClient()
            .PostAsJsonAsync("/api/account/forgot-password", new { email });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        var body = await LatestEmailAsync(factory, email, "Reset your password");

        // The link is HtmlEncode'd into the body, so the separator before token= is "&amp;".
        var token = Regex.Match(body, @"[?&;]token=([^""&]+)").Groups[1].Value;
        Assert.NotEmpty(token);

        return Uri.UnescapeDataString(token);
    }

    private static async Task<string> LatestEmailAsync(
        SecurityWebApplicationFactory factory, string email, string subject)
    {
        using var scope = factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        var message = await db.EmailOutboxMessages
            .Where(m => m.ToEmail == email && m.Subject == subject)
            .OrderByDescending(m => m.CreatedAt)
            .FirstOrDefaultAsync();

        Assert.NotNull(message);
        return message!.Body;
    }

    private static Task<HttpResponseMessage> ResetAsync(
        SecurityWebApplicationFactory factory, string token, string newPassword = NewPassword) =>
        factory.CreateApiClient().PostAsJsonAsync("/api/account/reset-password", new
        {
            email = Email,
            token,
            newPassword,
            confirmNewPassword = newPassword,
        });

    // ─── Wiring ──────────────────────────────────────────────────────────────

    [Fact]
    public void Identity_routes_password_reset_through_the_dedicated_provider()
    {
        // Registering the provider is not enough: without this line it sits unused and every
        // reset token keeps coming from the shared one, with its one-day lifespan.
        using var factory = Factory();
        factory.CreateApiClient();

        var identity = factory.Services.GetRequiredService<IOptions<IdentityOptions>>().Value;

        Assert.Equal(
            PasswordResetTokenProviderOptions.ProviderName,
            identity.Tokens.PasswordResetTokenProvider);
    }

    [Fact]
    public void Email_confirmation_keeps_the_shared_provider_and_its_own_lifetime()
    {
        // The point of a separate provider. Shortening reset must not shorten confirmation,
        // which is generated from the same UserManager and may reasonably live longer.
        using var factory = Factory(60);
        factory.CreateApiClient();

        var identity = factory.Services.GetRequiredService<IOptions<IdentityOptions>>().Value;
        var shared = factory.Services
            .GetRequiredService<IOptions<DataProtectionTokenProviderOptions>>().Value;

        Assert.Equal(TokenOptions.DefaultProvider, identity.Tokens.EmailConfirmationTokenProvider);
        Assert.Equal(TimeSpan.FromDays(1), shared.TokenLifespan);

        var reset = factory.Services
            .GetRequiredService<IOptions<PasswordResetTokenProviderOptions>>().Value;

        Assert.Equal(TimeSpan.FromSeconds(60), reset.TokenLifespan);
    }

    // ─── The flow still works ────────────────────────────────────────────────

    [Fact]
    public async Task A_link_used_inside_its_window_resets_the_password()
    {
        using var factory = Factory();
        await factory.CreateUserAsync("resetta");

        var token = await RequestResetTokenAsync(factory, Email);
        var response = await ResetAsync(factory, token);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);

        using var scope = factory.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser<Guid>>>();
        var user = await users.FindByEmailAsync(Email);

        Assert.True(await users.CheckPasswordAsync(user!, NewPassword));
    }

    [Fact]
    public async Task The_email_says_how_long_the_link_lasts()
    {
        // A 30-minute link that says nothing about expiring is a support call: the endpoint
        // answers an expired token and a forged one in the same words, on purpose, so the mail
        // is the only place a real user can learn which happened.
        using var factory = Factory();
        await factory.CreateUserAsync("resetta");

        await RequestResetTokenAsync(factory, Email);
        var body = await LatestEmailAsync(factory, Email, "Reset your password");

        Assert.Contains("30 minutes", body);
    }

    [Fact]
    public async Task The_stated_lifetime_follows_the_setting()
    {
        // The number in the message and the number the provider enforces are the same one, so
        // a deployment that changes the lifetime does not start lying to its users.
        using var factory = Factory(120);
        await factory.CreateUserAsync("resetta");

        await RequestResetTokenAsync(factory, Email);
        var body = await LatestEmailAsync(factory, Email, "Reset your password");

        Assert.Contains("2 minutes", body);
    }

    // ─── Expiry ──────────────────────────────────────────────────────────────

    [Fact]
    public async Task A_link_past_its_lifetime_is_refused()
    {
        // One second, so the wait is a wait and not a thirty-minute test. The provider compares
        // against the protected payload's own timestamp, so there is no clock to fake.
        using var factory = Factory(1);
        await factory.CreateUserAsync("resetta");

        var token = await RequestResetTokenAsync(factory, Email);

        await Task.Delay(TimeSpan.FromSeconds(2.5));

        var response = await ResetAsync(factory, token);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        // The same wording an unknown address and a forged token get (CR-10). An expired link
        // must not be the thing that tells a caller the account is real.
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("Invalid or expired reset request.", body);

        using var scope = factory.Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser<Guid>>>();
        var user = await users.FindByEmailAsync(Email);

        Assert.False(await users.CheckPasswordAsync(user!, NewPassword));
    }

    // ─── Invalidation, which must survive the change ─────────────────────────

    [Fact]
    public async Task A_link_stops_working_once_the_password_has_changed()
    {
        // Independent of the lifetime: the token is bound to the security stamp, which the
        // first reset rotates. This is what makes a reset link single-use, and it is the
        // property the pen-test suite's auth.reset-token check looks for.
        using var factory = Factory();
        await factory.CreateUserAsync("resetta");

        var token = await RequestResetTokenAsync(factory, Email);

        Assert.Equal(HttpStatusCode.OK, (await ResetAsync(factory, token)).StatusCode);

        var replay = await ResetAsync(factory, token, "ADifferentPassphrase77");

        Assert.Equal(HttpStatusCode.BadRequest, replay.StatusCode);
        Assert.Contains(
            "Invalid or expired reset request.", await replay.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Two_outstanding_links_do_not_interfere_until_one_is_used()
    {
        // Asking twice is ordinary user behaviour; both tokens are valid until one is spent.
        using var factory = Factory();
        await factory.CreateUserAsync("resetta");

        var first = await RequestResetTokenAsync(factory, Email);
        var second = await RequestResetTokenAsync(factory, Email);

        Assert.Equal(HttpStatusCode.OK, (await ResetAsync(factory, second)).StatusCode);

        // ...and the stamp rotation from that reset kills the one left over.
        Assert.Equal(
            HttpStatusCode.BadRequest,
            (await ResetAsync(factory, first, "YetAnotherPassphrase55")).StatusCode);
    }

    // ─── Misconfiguration stops the server ───────────────────────────────────

    [Theory]
    [InlineData("0")]
    [InlineData("-60")]
    [InlineData("86401")]
    [InlineData("30 minutes")]
    public void A_bad_lifetime_fails_startup_rather_than_being_honoured(string value)
    {
        // Read while the host is built, not lazily inside a Configure callback: a throw there
        // would surface on the first forgotten password and read as a reset bug.
        using var factory = new SecurityWebApplicationFactory(new Dictionary<string, string?>
        {
            [PasswordResetTokenProviderOptions.SettingKey] = value,
        });

        var thrown = Record.Exception(() => factory.CreateApiClient());

        Assert.NotNull(thrown);
        Assert.Contains(
            PasswordResetTokenProviderOptions.SettingKey, Flatten(thrown!));
    }

    private static string Flatten(Exception exception)
    {
        var text = new System.Text.StringBuilder();

        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            text.AppendLine(current.Message);
        }

        return text.ToString();
    }
}
