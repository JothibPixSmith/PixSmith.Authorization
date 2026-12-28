using System.Text.Json;
using System.Text;
using System.Net.Http.Json;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using PixSmith.Authorization.DataContext;
using PixSmith.Authorization.Services;
using PixSmith.Authorization.Domain.Entities;
using PixSmith.Authorization.Repositories.Interfaces;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.IntegrationTests;

/// <summary>
/// Boots the real host for testing the security-critical paths over HTTP: tenancy
/// enforcement, the admin policy, and signed tenant provisioning.
///
/// <para>
/// These checks live at the seam between the controllers and the services. The unit suite
/// proves each policy correct in isolation, which says nothing about whether the endpoints
/// actually consult it — a refactor could drop the check and leave every unit test passing.
/// </para>
///
/// <para>
/// Runs as "Testing", not "Development", so OpenIddict keeps its transport-security
/// requirement exactly as production does; the client therefore uses an https base address.
/// Two provisioning keys are generated per factory instance so the signature quorum is
/// exercised with real ECDSA signatures rather than a stub.
/// </para>
/// </summary>
public sealed class SecurityWebApplicationFactory : WebApplicationFactory<Program>
{
    private readonly SqliteConnection _connection = new("DataSource=:memory:");

    public const string AdminEmail = "admin@test.local";
    // Twelve characters or more, and absent from the breached-password list the Identity
    // policy now checks — "admin1234" is on it, which is why these are not the obvious
    // Admin1234!/User1234!. See CommonPasswordValidator.
    public const string AdminPassword = "AdminTest1234!";
    public const string UserPassword = "UserTest1234!";

    /// <summary>Provisioning signing keys. Private halves never leave the test process.</summary>
    public ECDsa KeyA { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);
    public ECDsa KeyB { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    /// <summary>
    /// A third enrolled key, on P-384 — the curve operator keys are being moved to. Enrolled
    /// alongside the P-256 pair rather than replacing them, because the mixed state is the one
    /// a real migration runs in and is therefore the one worth having cover for.
    /// </summary>
    public ECDsa KeyC { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP384);

    public const string KeyAId = "test-key-a";
    public const string KeyBId = "test-key-b";
    public const string KeyCId = "test-key-c-p384";

    private readonly Dictionary<string, string?> _settings;

    /// <param name="settings">
    /// Configuration applied after the defaults below, for the tests that need a setting the
    /// rest of the suite should keep — a refresh-token cap measured in seconds, say, so the
    /// absolute expiry can be reached without waiting thirty days.
    /// </param>
    public SecurityWebApplicationFactory(Dictionary<string, string?>? settings = null)
    {
        _settings = settings ?? [];
        TestSecrets.Ensure();
        _connection.Open();
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");

        // Also applied as host settings, which land in configuration *before* Program runs.
        // ConfigureAppConfiguration below adds its sources after AddInfrastructure has already
        // read builder.Configuration, so anything consumed during service registration — the
        // token certificates, which OpenIddict needs at that moment and cannot be handed later
        // — is invisible to it. Without this an override is silently ignored and the test runs
        // against whatever the default was, which is a passing test that proves nothing.
        // Both are applied, with the same values, so it does not matter which a given setting
        // is read through.
        foreach (var (key, value) in _settings)
        {
            if (value is not null) builder.UseSetting(key, value);
        }

        builder.ConfigureAppConfiguration((_, config) =>
        {
            config.AddInMemoryCollection(new Dictionary<string, string?>
            {
                // Seeds an administrator holding the platform Admin role.
                ["AdminSeed:Email"] = AdminEmail,
                ["AdminSeed:Username"] = "admin",
                ["AdminSeed:Password"] = AdminPassword,

                // The admin UI administers the server itself and is exempt from tenancy.
                ["TenantEnforcement:PlatformClients:0"] = "blazor-client",

                // A real two-of-two quorum.
                ["TenantProvisioning:RequiredSignatures"] = "2",
                ["TenantProvisioning:Keys:0:KeyId"] = KeyAId,
                ["TenantProvisioning:Keys:0:Holder"] = "Test Key A",
                ["TenantProvisioning:Keys:0:PublicKey"] = Convert.ToBase64String(KeyA.ExportSubjectPublicKeyInfo()),
                ["TenantProvisioning:Keys:1:KeyId"] = KeyBId,
                ["TenantProvisioning:Keys:1:Holder"] = "Test Key B",
                ["TenantProvisioning:Keys:1:PublicKey"] = Convert.ToBase64String(KeyB.ExportSubjectPublicKeyInfo()),
                ["TenantProvisioning:Keys:2:KeyId"] = KeyCId,
                ["TenantProvisioning:Keys:2:Holder"] = "Test Key C",
                ["TenantProvisioning:Keys:2:PublicKey"] = Convert.ToBase64String(KeyC.ExportSubjectPublicKeyInfo()),

                // The backfill would otherwise sweep every seeded user into a default
                // tenancy and mask exactly what these tests are checking.
                ["TenantBackfill:TenantName"] = "Backfill (unused)",
            });

            // Last wins, so a test can override any of the above.
            if (_settings.Count > 0) config.AddInMemoryCollection(_settings);
        });

        builder.ConfigureServices(services =>
        {
            var descriptor = services.SingleOrDefault(
                d => d.ServiceType == typeof(DbContextOptions<ApplicationDbContext>));
            if (descriptor is not null) services.Remove(descriptor);

            services.AddDbContext<ApplicationDbContext>(options =>
            {
                options.UseSqlite(_connection, sqlite =>
                    sqlite.MigrationsAssembly("PixSmith.Authorization.DataContext.Migrations.Sqlite"));
                options.UseOpenIddict<Guid>();
            });
        });
    }

    /// <summary>https, because the host enforces transport security outside Development.</summary>
    public HttpClient CreateApiClient() => CreateClient(new WebApplicationFactoryClientOptions
    {
        BaseAddress = new Uri("https://localhost/"),
        AllowAutoRedirect = false,
    });

    // ── Seeding, done through the real services rather than raw SQL ───────────

    public async Task<Guid> CreateUserAsync(
        string userName, string? platformRole = null, bool emailConfirmed = true)
    {
        using var scope = Services.CreateScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<IdentityUser<Guid>>>();

        var user = new IdentityUser<Guid>
        {
            Id = Guid.NewGuid(),
            UserName = userName,
            Email = $"{userName}@test.local",

            // SignIn.RequireConfirmedEmail is on, so an unconfirmed user cannot sign in at
            // all — which is the case the confirmation-reminder tests need.
            EmailConfirmed = emailConfirmed,
        };

        var result = await users.CreateAsync(user, UserPassword);
        if (!result.Succeeded)
            throw new InvalidOperationException(string.Join("; ", result.Errors.Select(e => e.Description)));

        if (platformRole is not null)
            await users.AddToRoleAsync(user, platformRole);

        return user.Id;
    }

    public async Task<Guid> CreateTenantAsync(string name)
    {
        using var scope = Services.CreateScope();
        var tenants = scope.ServiceProvider.GetRequiredService<ITenantRepository>();

        var tenant = Tenant.Create(name, null);
        await tenants.AddAsync(tenant);
        return tenant.Id;
    }

    public async Task AddMemberAsync(
        Guid tenantId, Guid userId, string[] roles, string? denyClientId = null)
    {
        using var scope = Services.CreateScope();
        var memberships = scope.ServiceProvider.GetRequiredService<ITenantMembershipRepository>();

        var membership = TenantMembership.Create(tenantId, userId, roles);
        if (denyClientId is not null) membership.DenyApplication(denyClientId, "denied by test");

        await memberships.AddAsync(membership);
    }

    public async Task DeactivateTenantAsync(Guid tenantId)
    {
        using var scope = Services.CreateScope();
        var tenants = scope.ServiceProvider.GetRequiredService<ITenantRepository>();

        var tenant = await tenants.GetByIdAsync(tenantId)
            ?? throw new InvalidOperationException("Tenant not found.");

        tenant.Deactivate();
        await tenants.UpdateAsync(tenant);
    }

    public async Task SubscribeAsync(Guid tenantId, string clientId)
    {
        using var scope = Services.CreateScope();
        var subscriptions = scope.ServiceProvider.GetRequiredService<ITenantApplicationRepository>();
        await subscriptions.AddAsync(TenantApplication.Create(tenantId, clientId));
    }

    /// <param name="consentType">
    /// Defaults to the production default, <c>explicit</c>, so every test driving the redirect
    /// flow goes through the consent page added in CR-23 — the driver clicks Allow, which is
    /// what a user does. Defaulting to <c>implicit</c> here would have been easier and would
    /// have left the consent page untested by everything except the tests written for it.
    /// </param>
    public async Task RegisterClientAsync(
        string clientId, string[] grantTypes, string[] scopes,
        string? clientSecret = null, bool confidential = false,
        string consentType = ConsentTypes.Explicit)
    {
        using var scope = Services.CreateScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientSecret = clientSecret,
            DisplayName = clientId,
            ClientType = confidential ? ClientTypes.Confidential : ClientTypes.Public,
            ConsentType = consentType,
            Permissions = { Permissions.Endpoints.Token },
        };

        foreach (var grant in grantTypes)
            descriptor.Permissions.Add(Permissions.Prefixes.GrantType + grant);

        if (grantTypes.Contains("authorization_code"))
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Authorization);
            descriptor.Permissions.Add(Permissions.ResponseTypes.Code);
            descriptor.RedirectUris.Add(new Uri($"{RedirectBase}/{clientId}"));

            // PkcePolicy backfills this at startup; a client registered mid-test misses that
            // pass, so require it here rather than silently testing a weaker client than
            // production would ever have.
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
        }
        foreach (var s in scopes)
            descriptor.Permissions.Add(Permissions.Prefixes.Scope + s);

        await apps.CreateAsync(descriptor);
    }

    /// <summary>
    /// Creates a client through <c>IOidcAppService</c> — the same path the admin API uses —
    /// so its validation is exercised. <c>RegisterClientAsync</c> goes straight to the
    /// OpenIddict manager and deliberately bypasses it.
    /// </summary>
    public async Task<(bool Succeeded, string Error)> CreateOidcAppAsync(
        string clientId, string[] grantTypes, string[] scopes, bool confidential = false,
        bool allowIntrospection = false, string? consentType = null,
        List<string>? responseModes = null)
    {
        using var scope = Services.CreateScope();
        var apps = scope.ServiceProvider
            .GetRequiredService<Services.Interfaces.IOidcAppService>();

        var result = await apps.CreateAsync(new DataContext.CreateOidcAppRequest(
            ClientId: clientId,
            ClientSecret: confidential ? "secret-for-tests" : null,
            DisplayName: clientId,
            ClientType: confidential ? ClientTypes.Confidential : ClientTypes.Public,
            RedirectUris: [],
            PostLogoutRedirectUris: [],
            Scopes: [.. scopes],
            GrantTypes: [.. grantTypes],
            PkceExempt: false,
            AllowIntrospection: allowIntrospection,
            ConsentType: consentType,
            ResponseModes: responseModes));

        return (result.IsSuccess, result.Error ?? string.Empty);
    }

    /// <summary>
    /// The client's registered permission strings. Endpoint permissions are the subject of
    /// CR-7: a grant with no matching <c>ept:…</c> permission is refused at the endpoint, so
    /// the two have to be asserted separately.
    /// </summary>
    public async Task<IReadOnlyList<string>> GetClientPermissionsAsync(string clientId)
    {
        using var scope = Services.CreateScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();

        var app = await apps.FindByClientIdAsync(clientId)
            ?? throw new InvalidOperationException($"no client '{clientId}'.");

        return [.. await apps.GetPermissionsAsync(app)];
    }

    /// <summary>
    /// When the user's current refresh token expires, read from the token store.
    ///
    /// <para>
    /// Refresh tokens are encrypted JWEs, so a test cannot decode one to look at its expiry —
    /// and the store is where OpenIddict enforces it anyway. Rolling refresh tokens mean the
    /// redeemed ones are still present, so only the valid entry counts.
    /// </para>
    /// </summary>
    public async Task<DateTimeOffset?> RefreshTokenExpiryAsync(Guid userId)
    {
        using var scope = Services.CreateScope();
        var tokens = scope.ServiceProvider.GetRequiredService<IOpenIddictTokenManager>();

        await foreach (var token in tokens.FindBySubjectAsync(userId.ToString()))
        {
            // The store keeps the RFC 8693 identifier
            // ("urn:ietf:params:oauth:token-type:refresh_token"), not the short hint a client
            // sends, so this matches the suffix rather than hard-coding either spelling.
            var type = await tokens.GetTypeAsync(token);
            if (type is null
                || !type.EndsWith(TokenTypeHints.RefreshToken, StringComparison.Ordinal))
            {
                continue;
            }

            if (await tokens.GetStatusAsync(token) != Statuses.Valid) continue;

            return await tokens.GetExpirationDateAsync(token);
        }

        return null;
    }

    /// <summary>
    /// Adds a second (or third) redirect URI to an existing client. Needed to test that the
    /// consent answer is bound to the URI the page was rendered for: with only one registered
    /// URI, swapping it is refused by OpenIddict and the binding is never reached.
    /// </summary>
    public async Task AddRedirectUriAsync(string clientId, string uri)
    {
        using var scope = Services.CreateScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();

        var app = await apps.FindByClientIdAsync(clientId)
            ?? throw new InvalidOperationException($"no client '{clientId}'");

        var descriptor = new OpenIddictApplicationDescriptor();
        await apps.PopulateAsync(descriptor, app);
        descriptor.RedirectUris.Add(new Uri(uri));

        await apps.UpdateAsync(app, descriptor);
    }

    /// <summary>Null when no client with that id exists.</summary>
    public async Task<object?> FindClientAsync(string clientId)
    {
        using var scope = Services.CreateScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        return await apps.FindByClientIdAsync(clientId);
    }

    public const string RedirectBase = "https://test.local/callback";

    /// <summary>
    /// Obtains a user access token the way a real client does: sign in at the server's login
    /// page, then authorization code + PKCE.
    ///
    /// <para>
    /// These tests used to post the password grant, which was removed — the admin UI and the
    /// provisioning scripts were its only users, and advertising it was a pen-test finding.
    /// Driving the real redirect flow here means the tests exercise the same path browsers
    /// take, including the tenancy decision made at the authorization endpoint.
    /// </para>
    /// </summary>
    /// <summary>The outcome of a full authorization-code exchange, including a refusal.</summary>
    public sealed record TokenOutcome(
        string? AccessToken, string? Error, string? ErrorDescription)
    {
        public bool Succeeded => AccessToken is not null;
    }

    /// <summary>
    /// Makes sure the client will accept the test callback. Seeded clients (blazor-client)
    /// register their real redirect URIs, and OpenIddict rejects any other, so the test URI
    /// has to be added rather than assumed.
    /// </summary>
    public async Task EnsureRedirectUriAsync(string clientId)
    {
        using var scope = Services.CreateScope();
        var apps = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();

        var app = await apps.FindByClientIdAsync(clientId);
        if (app is null) return;

        var expected = new Uri($"{RedirectBase}/{clientId}");
        var existing = await apps.GetRedirectUrisAsync(app);
        if (existing.Contains(expected.AbsoluteUri)) return;

        var descriptor = new OpenIddictApplicationDescriptor();
        await apps.PopulateAsync(descriptor, app);
        descriptor.RedirectUris.Add(expected);

        // The authorization endpoint must be permitted for the redirect to mean anything.
        descriptor.Permissions.Add(Permissions.Endpoints.Authorization);
        descriptor.Permissions.Add(Permissions.ResponseTypes.Code);
        descriptor.Permissions.Add(Permissions.Prefixes.GrantType + "authorization_code");

        await apps.UpdateAsync(app, descriptor);
    }

    /// <summary>
    /// Like <see cref="GetUserTokenAsync"/> but returns a refusal instead of throwing, for
    /// the tests that assert access is denied. A tenancy denial now surfaces as
    /// <c>error=access_denied</c> on the authorization redirect rather than as a failed token
    /// request, because the decision is made at the authorization endpoint.
    /// </summary>
    public async Task<TokenOutcome> TryGetUserTokenAsync(
        string clientId, string email, string scope, string? organization = null)
    {
        try
        {
            return new TokenOutcome(
                await GetUserTokenAsync(clientId, email, scope, organization), null, null);
        }
        catch (AuthorizationRefusedException refused)
        {
            return new TokenOutcome(null, refused.Error, refused.ErrorDescription);
        }
    }

    public sealed class AuthorizationRefusedException(string? error, string? description)
        : Exception($"authorization refused: {error} — {description}")
    {
        public string? Error { get; } = error;
        public string? ErrorDescription { get; } = description;
    }

    public async Task<string> GetUserTokenAsync(
        string clientId, string email, string scope, string? organization = null) =>
        (await GetUserTokensAsync(clientId, email, scope, organization)).AccessToken!;

    /// <summary>Both tokens from one exchange, for the tests that need the refresh token.</summary>
    public sealed record TokenPair(string? AccessToken, string? RefreshToken);

    /// <summary>
    /// The full exchange. <see cref="GetUserTokenAsync"/> is the common case; this exists
    /// because revocation can only be observed through the refresh token — an access token is
    /// a self-contained JWT and keeps validating until it expires either way.
    /// </summary>
    public async Task<TokenPair> GetUserTokensAsync(
        string clientId, string email, string scope, string? organization = null)
    {
        var authorized = await AuthorizeForCodeAsync(clientId, email, scope, organization);

        var token = await RedeemAsync(authorized);
        var redeemed = await token.Content.ReadFromJsonAsync<JsonElement>();
        if (!token.IsSuccessStatusCode)
            throw new InvalidOperationException($"token exchange failed: {redeemed}");

        return new TokenPair(
            redeemed.GetProperty("access_token").GetString(),
            redeemed.TryGetProperty("refresh_token", out var issued) ? issued.GetString() : null);
    }

    /// <summary>An authorization code in hand, with everything needed to redeem it.</summary>
    private sealed record AuthorizedCode(
        HttpClient Client, string ClientId, string RedirectUri, string Code, string Verifier);

    /// <summary>The outcome of redeeming a code, including a refusal.</summary>
    public sealed record CodeExchange(System.Net.HttpStatusCode Status, string? Error);

    /// <summary>
    /// Drives the flow to a code, waits, and only then redeems it. Separated from
    /// <see cref="GetUserTokensAsync"/> because the authorization-code lifetime cannot be
    /// observed any other way: the code has to sit unredeemed while the clock runs.
    /// </summary>
    public async Task<CodeExchange> RedeemCodeAfterAsync(
        string clientId, string email, string scope, TimeSpan delay,
        string? organization = null)
    {
        var authorized = await AuthorizeForCodeAsync(clientId, email, scope, organization);

        if (delay > TimeSpan.Zero) await Task.Delay(delay);

        var response = await RedeemAsync(authorized);
        var body = await response.Content.ReadFromJsonAsync<JsonElement>();

        return new CodeExchange(
            response.StatusCode,
            body.TryGetProperty("error", out var error) ? error.GetString() : null);
    }

    private Task<HttpResponseMessage> RedeemAsync(AuthorizedCode authorized) =>
        authorized.Client.PostAsync("/connect/token", new FormUrlEncodedContent(
        [
            new KeyValuePair<string, string>("grant_type", "authorization_code"),
            new("client_id", authorized.ClientId),
            new("redirect_uri", authorized.RedirectUri),
            new("code", authorized.Code),
            new("code_verifier", authorized.Verifier),
        ]));

    /// <summary>
    /// A cookie-keeping client signed in at the server's own login page — the state a browser
    /// is in when it arrives at <c>/connect/authorize</c>. Public so a test can drive the
    /// authorization request itself and look at what comes back, which is the only way to
    /// assert anything about the consent page.
    /// </summary>
    public async Task<HttpClient> SignInBrowserAsync(string email)
    {
        // https, for the same reason CreateApiClient uses it: the host enforces transport
        // security outside Development, and the protocol endpoints refuse plain HTTP.
        var client = CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost/"),
            AllowAutoRedirect = false,
            HandleCookies = true,
        });

        var form = await client.GetAsync("/Account/Login");
        form.EnsureSuccessStatusCode();
        var html = await form.Content.ReadAsStringAsync();
        var antiforgery = System.Text.RegularExpressions.Regex.Match(
            html, "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;

        var password = email.StartsWith("admin", StringComparison.OrdinalIgnoreCase)
            ? AdminPassword
            : UserPassword;

        var login = await client.PostAsync("/Account/Login", new FormUrlEncodedContent(
        [
            new KeyValuePair<string, string>("Email", email),
            new("Password", password),
            new("__RequestVerificationToken", antiforgery),
        ]));

        if (login.StatusCode != System.Net.HttpStatusCode.Found)
        {
            throw new InvalidOperationException(
                $"sign-in for {email} did not redirect (got {(int)login.StatusCode}); "
                + "the credentials or the login page changed.");
        }

        return client;
    }

    /// <summary>
    /// A PKCE verifier and its S256 challenge, for a test building its own authorization
    /// request. Every authorization-code client here requires PKCE, so there is no shorter
    /// way to make a valid request.
    /// </summary>
    public static (string Verifier, string Challenge) CreatePkcePair()
    {
        var verifier = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var challenge = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        return (verifier, challenge);
    }

    /// <summary>
    /// Submits a consent page the way a browser would. Public for the consent tests, which
    /// render the page themselves to assert what it says before answering it.
    /// </summary>
    public static Task<HttpResponseMessage> SubmitConsentAsync(
        HttpClient client, HttpResponseMessage page, bool accept) =>
        AnswerConsentAsync(client, page, accept);

    /// <param name="consent">
    /// What to do if the consent page appears: true clicks Allow, false clicks "No, don't
    /// allow". A test that wants to observe the page itself should drive the request directly
    /// rather than through here.
    /// </param>
    private async Task<AuthorizedCode> AuthorizeForCodeAsync(
        string clientId, string email, string scope, string? organization = null,
        bool consent = true)
    {
        await EnsureRedirectUriAsync(clientId);

        var client = await SignInBrowserAsync(email);

        // ── Authorization request ────────────────────────────────────────────
        var verifier = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var challenge = Convert.ToBase64String(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

        var redirectUri = $"{RedirectBase}/{clientId}";
        var authorize = $"/connect/authorize?client_id={Uri.EscapeDataString(clientId)}"
            + "&response_type=code"
            + $"&redirect_uri={Uri.EscapeDataString(redirectUri)}"
            + $"&scope={Uri.EscapeDataString(scope)}"
            + $"&code_challenge={challenge}&code_challenge_method=S256&state=test"
            + (organization is null ? "" : $"&organization={Uri.EscapeDataString(organization)}");

        var authorized = await client.GetAsync(authorize);

        // ── Consent (CR-23) ──────────────────────────────────────────────────
        // A client whose consent type is explicit or systematic answers the authorization
        // request with a page, not a redirect. A real user clicks Allow, so the driver does
        // too — otherwise every flow test would have to configure its client to skip consent
        // and none of them would exercise the production default.
        if (authorized.StatusCode == System.Net.HttpStatusCode.OK)
            authorized = await AnswerConsentAsync(client, authorized, accept: consent);

        if (authorized.StatusCode != System.Net.HttpStatusCode.Found)
        {
            throw new InvalidOperationException(
                $"/connect/authorize returned {(int)authorized.StatusCode}, not a redirect. "
                + $"Body: {await authorized.Content.ReadAsStringAsync()}");
        }

        var location = authorized.Headers.Location
            ?? throw new InvalidOperationException("authorize redirect carried no Location.");

        var parameters = location.Query.TrimStart('?').Split('&')
            .Select(pair => pair.Split('=', 2))
            .Where(pair => pair.Length == 2)
            .ToDictionary(pair => pair[0], pair => Uri.UnescapeDataString(pair[1]));

        // A tenancy refusal comes back on the redirect, not as an exception.
        if (parameters.TryGetValue("error", out var error))
        {
            throw new AuthorizationRefusedException(
                error, parameters.GetValueOrDefault("error_description"));
        }

        var code = location.Query.TrimStart('?').Split('&')
            .Select(pair => pair.Split('=', 2))
            .Where(pair => pair.Length == 2 && pair[0] == "code")
            .Select(pair => Uri.UnescapeDataString(pair[1]))
            .FirstOrDefault()
            ?? throw new InvalidOperationException(
                $"authorize did not return a code: {location.Query}");

        return new AuthorizedCode(client, clientId, redirectUri, code, verifier);
    }

    /// <summary>
    /// Submits the consent form the way a browser would: every hidden field re-posted, the
    /// antiforgery token included, and the chosen button's value as <c>consent</c>. Parsing
    /// the rendered HTML rather than rebuilding the request from what the test knows is
    /// deliberate — it is what makes the page's own hidden fields part of what is asserted.
    /// </summary>
    private static async Task<HttpResponseMessage> AnswerConsentAsync(
        HttpClient client, HttpResponseMessage page, bool accept)
    {
        var html = await page.Content.ReadAsStringAsync();

        if (!html.Contains("action=\"/connect/authorize\"", StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                "/connect/authorize returned a page that is not the consent form: " + html);
        }

        var fields = System.Text.RegularExpressions.Regex.Matches(
                html, "<input[^>]*type=\"hidden\"[^>]*>")
            .Select(m => m.Value)
            .Concat(System.Text.RegularExpressions.Regex.Matches(
                html, "<input name=\"__RequestVerificationToken\"[^>]*>").Select(m => m.Value))
            .Distinct(StringComparer.Ordinal)
            .Select(tag => (
                Name: System.Text.RegularExpressions.Regex.Match(tag, "name=\"([^\"]+)\"").Groups[1].Value,
                Value: System.Text.RegularExpressions.Regex.Match(tag, "value=\"([^\"]*)\"").Groups[1].Value))
            .Where(f => f.Name.Length > 0)
            .Select(f => new KeyValuePair<string, string>(
                f.Name, System.Net.WebUtility.HtmlDecode(f.Value)))
            .ToList();

        fields.Add(new KeyValuePair<string, string>("consent", accept ? "accept" : "deny"));

        return await client.PostAsync("/connect/authorize", new FormUrlEncodedContent(fields));
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (!disposing) return;

        _connection.Dispose();
        KeyA.Dispose();
        KeyB.Dispose();
        KeyC.Dispose();
    }
}
