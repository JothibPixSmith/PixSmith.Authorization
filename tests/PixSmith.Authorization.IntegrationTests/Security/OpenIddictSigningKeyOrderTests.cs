using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AwesomeAssertions;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using Xunit;

namespace PixSmith.Authorization.IntegrationTests.Security;

/// <summary>
/// CR-20: a retiring signing certificate is published beside the current one, and which of the
/// two actually signs is OpenIddict's decision, not ours.
///
/// <para>
/// These tests exist to pin that decision. <c>OpenIddictCertificates</c> registers the current
/// certificate first and the retiring one second, and that order is discarded: OpenIddict sorts
/// <c>OpenIddictServerOptions.SigningCredentials</c> in its own <c>PostConfigure</c> and signs
/// with <c>SigningCredentials.First()</c>. Among valid X.509 keys its comparer prefers "the one
/// with the furthest expiration date" — so the key that signs is the one that expires last,
/// regardless of which configuration slot it came from, when it was issued, or what it is
/// called.
/// </para>
///
/// <para>
/// That is load-bearing in a way nothing else in the suite would catch. An OpenIddict upgrade
/// that changed the comparer to, say, registration order or newest-issued-first would silently
/// re-point a production deployment mid-rollover at the key it was withdrawing — tokens would
/// keep validating, nothing would throw, and the only visible symptom would be a <c>kid</c> no
/// one was looking at. So the rule is asserted deliberately against its own grain: the
/// certificate in the <c>Signing</c> slot is given the <b>nearer</b> expiry, and the retiring
/// one the further, so a test that passes proves the expiry ordering really is what decides and
/// not the slot. If OpenIddict's ordering changes, these fail.
/// </para>
/// </summary>
public sealed class OpenIddictSigningKeyOrderTests
{
    private const string CertPassword = "signing-key-order-tests";

    // Far enough apart that nothing about clock skew or test duration can reorder them.
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    /// <param name="currentExpiresInDays">Expiry of the certificate in the Signing slot.</param>
    /// <param name="retiringExpiresInDays">
    /// Expiry of the certificate in the SigningRetiring slot, or null to configure no retiring
    /// certificate at all.
    /// </param>
    /// <param name="currentValidFrom">
    /// NotBefore of the certificate in the Signing slot, relative to now. Negative is the
    /// ordinary case; a positive offset is the pre-published certificate of a gentle rollover,
    /// which OpenIddict demotes until it is valid.
    /// </param>
    private static SecurityWebApplicationFactory Factory(
        out string currentKid,
        out string? retiringKid,
        int currentExpiresInDays = 200,
        int? retiringExpiresInDays = 2000,
        TimeSpan? currentValidFrom = null)
    {
        var current = SelfSigned(
            "Current Signing", currentExpiresInDays, X509KeyUsageFlags.DigitalSignature,
            currentValidFrom ?? TimeSpan.FromDays(-1));
        var encryption = SelfSigned("Encryption", 2000, X509KeyUsageFlags.KeyEncipherment);

        currentKid = Thumbprint(current);

        var settings = new Dictionary<string, string?>
        {
            ["OpenIddict:Certificates:Signing:Base64"] = Pkcs12(current),
            ["OpenIddict:Certificates:Signing:Password"] = CertPassword,
            ["OpenIddict:Certificates:Encryption:Base64"] = Pkcs12(encryption),
            ["OpenIddict:Certificates:Encryption:Password"] = CertPassword,
        };

        if (retiringExpiresInDays is int days)
        {
            var retiring = SelfSigned("Retiring Signing", days, X509KeyUsageFlags.DigitalSignature);
            retiringKid = Thumbprint(retiring);
            settings["OpenIddict:Certificates:SigningRetiring:Base64"] = Pkcs12(retiring);
            settings["OpenIddict:Certificates:SigningRetiring:Password"] = CertPassword;
        }
        else
        {
            retiringKid = null;
        }

        return new SecurityWebApplicationFactory(settings);
    }

    private static X509Certificate2 SelfSigned(
        string cn, int expiresInDays, X509KeyUsageFlags usage, TimeSpan? validFrom = null)
    {
        using var key = RSA.Create(3072);
        var request = new CertificateRequest(
            $"CN=PixSmith Test {cn}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, critical: true));

        return request.CreateSelfSigned(
            Now.Add(validFrom ?? TimeSpan.FromDays(-1)), Now.AddDays(expiresInDays));
    }

    private static string Pkcs12(X509Certificate2 certificate) =>
        Convert.ToBase64String(certificate.Export(X509ContentType.Pkcs12, CertPassword));

    // OpenIddict derives the kid from the certificate thumbprint, which is what appears in the
    // JWKS and in a token header.
    private static string Thumbprint(X509Certificate2 certificate) => certificate.Thumbprint;

    private static IReadOnlyList<SigningCredentials> SigningCredentials(
        SecurityWebApplicationFactory factory)
    {
        _ = factory.CreateApiClient();   // forces the host to build

        return factory.Services.GetRequiredService<IOptions<OpenIddictServerOptions>>()
            .Value.SigningCredentials;
    }

    [Fact]
    public void The_certificate_that_expires_last_is_the_one_that_signs()
    {
        // The Signing slot deliberately holds the certificate with the NEARER expiry, so this
        // can only pass if expiry — not the slot, and not registration order — decides.
        using var factory = Factory(out var currentKid, out var retiringKid,
            currentExpiresInDays: 200, retiringExpiresInDays: 2000);

        var credentials = SigningCredentials(factory);

        credentials.Should().HaveCount(2, "both signing certificates must be registered");
        credentials[0].Key.KeyId.Should().Be(
            retiringKid,
            "OpenIddict sorts signing credentials by furthest certificate expiry and signs with " +
            "the first. If this fails, OpenIddict's ordering has changed and a rollover can now " +
            "sign with the wrong key — read the comparer in OpenIddictServerConfiguration.");
        credentials[1].Key.KeyId.Should().Be(currentKid);
    }

    [Fact]
    public void Reversing_the_expiry_dates_reverses_which_key_signs()
    {
        // The same assertion with the dates the other way round. Together with the test above
        // this shows the ordering tracks the expiry rather than happening to match one layout:
        // a comparer that always preferred the second registration would pass one and fail this.
        using var factory = Factory(out var currentKid, out _,
            currentExpiresInDays: 2000, retiringExpiresInDays: 200);

        var credentials = SigningCredentials(factory);

        credentials.Should().HaveCount(2);
        credentials[0].Key.KeyId.Should().Be(
            currentKid, "the current certificate now outlives the retiring one, so it signs");
    }

    [Fact]
    public async Task Both_keys_are_published_in_the_JWKS()
    {
        using var factory = Factory(out var currentKid, out var retiringKid);
        var client = factory.CreateApiClient();

        var jwks = await client.GetFromJsonAsync<JsonElement>("/.well-known/jwks");
        var kids = jwks.GetProperty("keys").EnumerateArray()
            .Select(k => k.GetProperty("kid").GetString())
            .ToList();

        // The whole point of the retiring slot: tokens signed by the outgoing key keep
        // validating in applications that fetch JWKS and select by kid.
        kids.Should().BeEquivalentTo([retiringKid, currentKid]);
    }

    [Fact]
    public async Task No_private_key_material_is_published()
    {
        using var factory = Factory(out _, out _);
        var client = factory.CreateApiClient();

        var jwks = await client.GetStringAsync("/.well-known/jwks");

        // RSA private parameters, by their JWK member names.
        foreach (var member in new[] { "\"d\"", "\"p\"", "\"q\"", "\"dp\"", "\"dq\"", "\"qi\"" })
        {
            jwks.Should().NotContain(member, "the JWKS publishes public halves only");
        }
    }

    [Fact]
    public async Task A_token_is_signed_by_the_key_the_options_put_first()
    {
        using var factory = Factory(out _, out var retiringKid);
        var client = factory.CreateApiClient();

        var credentials = SigningCredentials(factory);

        // blazor-client is a platform client, so this needs no tenancy fixture; the admin user
        // is seeded. What matters here is only the header of a genuinely issued token.
        var token = await factory.GetUserTokenAsync(
            "blazor-client", SecurityWebApplicationFactory.AdminEmail, "openid api");

        var header = JsonSerializer.Deserialize<JsonElement>(
            Base64UrlEncoder.Decode(token.Split('.')[0]));

        // Asserted against the live options AND against the expiry rule, so this fails whether
        // the ordering changes or the signing selection stops using the first credential.
        header.GetProperty("kid").GetString().Should().Be(credentials[0].Key.KeyId);
        header.GetProperty("kid").GetString().Should().Be(retiringKid);
    }

    [Fact]
    public async Task A_not_yet_valid_certificate_is_published_but_does_not_sign()
    {
        // The pre-publish step of a gentle rollover: the new certificate is deployed in the
        // Signing slot with a start date in the future, and given the furthest expiry so that
        // nothing but its NotBefore keeps it from signing.
        using var factory = Factory(out var currentKid, out var retiringKid,
            currentExpiresInDays: 3000, retiringExpiresInDays: 2000,
            currentValidFrom: TimeSpan.FromDays(3));

        var credentials = SigningCredentials(factory);
        var client = factory.CreateApiClient();

        credentials[0].Key.KeyId.Should().Be(
            retiringKid,
            "OpenIddict demotes a certificate whose NotBefore has not passed, so the outgoing " +
            "key goes on signing even though the new one has the furthest expiry");
        credentials[1].Key.KeyId.Should().Be(currentKid);

        // Published regardless, which is the whole point of pre-publishing: a client that
        // refreshes the JWKS on a timer already holds the new key before anything signs with it.
        var jwks = await client.GetFromJsonAsync<JsonElement>("/.well-known/jwks");
        jwks.GetProperty("keys").EnumerateArray()
            .Select(k => k.GetProperty("kid").GetString())
            .Should().BeEquivalentTo([retiringKid, currentKid]);

        var token = await factory.GetUserTokenAsync(
            "blazor-client", SecurityWebApplicationFactory.AdminEmail, "openid api");
        JsonSerializer.Deserialize<JsonElement>(Base64UrlEncoder.Decode(token.Split('.')[0]))
            .GetProperty("kid").GetString()
            .Should().Be(retiringKid, "a real token must come from the key that actually signs");
    }

    /// <summary>
    /// A clock the test moves. OpenIddict resolves <c>TimeProvider</c> from the container
    /// (<c>options.TimeProvider ??= _provider.GetService&lt;TimeProvider&gt;()</c>) and the
    /// signing-credential sort reads it, so this is what makes the question below answerable
    /// without waiting for a real start date to pass.
    /// </summary>
    private sealed class MovableClock(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now = _now.Add(by);
    }

    [Fact]
    public void The_order_is_settled_at_startup_and_not_rechecked_while_running()
    {
        // CR-21's question, settled against a clock the test controls rather than by waiting.
        // The certificate in the Signing slot has the furthest expiry — so it would win on
        // every other criterion — and a NotBefore three days out, so only its validity date
        // keeps it from signing.
        var clock = new MovableClock(DateTimeOffset.UtcNow);

        using var factory = Factory(out var currentKid, out var retiringKid,
            currentExpiresInDays: 3000, retiringExpiresInDays: 2000,
            currentValidFrom: TimeSpan.FromDays(3));

        using var host = factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddSingleton<TimeProvider>(clock)));

        var options = host.Services.GetRequiredService<IOptions<OpenIddictServerOptions>>();

        options.Value.SigningCredentials[0].Key.KeyId.Should().Be(
            retiringKid, "the new certificate is not valid yet, so OpenIddict demotes it");

        // Past the new certificate's start date. Nothing about the sort is recomputed: it runs
        // in a PostConfigure against a `now` captured once, and IOptions caches the result.
        clock.Advance(TimeSpan.FromDays(4));

        options.Value.SigningCredentials[0].Key.KeyId.Should().Be(
            retiringKid,
            "the ordering is settled when the options are first built and never revisited, so " +
            "a certificate becoming valid mid-process does not take over until a restart. If " +
            "this fails, OpenIddict now re-evaluates the dates and the rollover guidance in " +
            "INTEGRATION.md no longer needs its restart step.");

        options.Value.SigningCredentials[1].Key.KeyId.Should().Be(currentKid);
    }

    [Fact]
    public void A_restart_after_the_start_date_switches_to_the_new_key()
    {
        // The other half of the same question, and what makes the restart step in
        // INTEGRATION.md true rather than superstition: the identical pair of certificates,
        // with the host started at a time past the new one's NotBefore, puts the new key
        // first. Nothing changes about the configuration — only when the process started.
        using var factory = Factory(out var currentKid, out var retiringKid,
            currentExpiresInDays: 3000, retiringExpiresInDays: 2000,
            currentValidFrom: TimeSpan.FromDays(3));

        using var host = factory.WithWebHostBuilder(builder =>
            builder.ConfigureServices(services => services.AddSingleton<TimeProvider>(
                new MovableClock(DateTimeOffset.UtcNow.AddDays(4)))));

        var credentials = host.Services
            .GetRequiredService<IOptions<OpenIddictServerOptions>>().Value.SigningCredentials;

        credentials[0].Key.KeyId.Should().Be(
            currentKid, "started after the start date, the new certificate is valid and has " +
                        "the furthest expiry, so it now signs");
        credentials[1].Key.KeyId.Should().Be(retiringKid);
    }

    [Fact]
    public void A_single_signing_certificate_still_works_unchanged()
    {
        using var factory = Factory(out var currentKid, out _, retiringExpiresInDays: null);

        var credentials = SigningCredentials(factory);

        credentials.Should().HaveCount(1, "SigningRetiring is optional");
        credentials[0].Key.KeyId.Should().Be(currentKid);
    }

    [Fact]
    public void A_retiring_certificate_without_a_current_one_is_refused()
    {
        var retiring = SelfSigned("Retiring Only", 2000, X509KeyUsageFlags.DigitalSignature);
        var encryption = SelfSigned("Encryption", 2000, X509KeyUsageFlags.KeyEncipherment);

        using var factory = new SecurityWebApplicationFactory(new Dictionary<string, string?>
        {
            ["OpenIddict:Certificates:SigningRetiring:Base64"] = Pkcs12(retiring),
            ["OpenIddict:Certificates:SigningRetiring:Password"] = CertPassword,
            ["OpenIddict:Certificates:Encryption:Base64"] = Pkcs12(encryption),
            ["OpenIddict:Certificates:Encryption:Password"] = CertPassword,
        });

        // Configuring only the retiring half would make it the current key, which is the
        // opposite of withdrawing it.
        var act = () => factory.CreateApiClient();

        act.Should().Throw<Exception>()
            .Where(e => e.ToString().Contains("SigningRetiring"));
    }
}
