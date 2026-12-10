using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;

namespace PixSmith.Authorization.Infrastructure.OpenIddict;

/// <summary>
/// Seeds default OAuth clients and scopes into OpenIddict on startup.
/// In production you'd manage this through the Admin dashboard instead.
/// </summary>
public sealed class OpenIddictSeeder(IServiceProvider serviceProvider, IConfiguration configuration) : IHostedService
{
	public async Task StartAsync(CancellationToken cancellationToken)
	{
		await using var scope = serviceProvider.CreateAsyncScope();

		var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
		var scopeManager = scope.ServiceProvider.GetRequiredService<IOpenIddictScopeManager>();
		var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole<Guid>>>();

		// ─── Seed Identity Roles ───────────────────────────────────────────

		await EnsureRoleAsync(roleManager, "Admin", cancellationToken);
		await EnsureRoleAsync(roleManager, "User", cancellationToken);

		// ─── Seed Scopes ───────────────────────────────────────────────────

		// These two keep the historical "resource-server" audience so existing integrations
		// keep validating. Per-application scopes are created through the admin API
		// (/api/admin/oidc-scopes) rather than seeded here — see docs/MULTI-TENANCY.md.
		await EnsureScopeAsync(scopeManager, "api", "API Access", "resource-server", cancellationToken);
		await EnsureScopeAsync(scopeManager, "admin", "Admin Access", "resource-server", cancellationToken);

		// ─── Seed Blazor WASM Client (Public / PKCE + ROPC) ──────────────────

		var blazorClientId = configuration["OpenIddict:BlazorClient:ClientId"]
			?? throw new InvalidOperationException("OpenIddict:BlazorClient:ClientId is required.");
		var blazorBase = (configuration["OpenIddict:BlazorClient:BaseUri"] ?? "https://localhost:7100").TrimEnd('/');

		var blazorDescriptor = new OpenIddictApplicationDescriptor
		{
			ClientId = blazorClientId,
			ClientType = OpenIddictConstants.ClientTypes.Public,
			DisplayName = "Blazor WASM Client",
			// ── CR-23 ──────────────────────────────────────────────────────────
			// Implicit: this is the server's own administration UI, served from the server's
			// own origin, so asking the administrator to consent to the server reading their
			// profile is a dialog with no decision in it. It is the one case where implicit
			// consent on a *public* client is intended (ASVS 10.7.1 wants consent for
			// third-party clients); OidcAppService logs and audits the combination whenever
			// anyone configures it through the admin API, because for any other client it is
			// a client that cannot prove which application it is and is never asked.
			ConsentType = OpenIddictConstants.ConsentTypes.Implicit,
			RedirectUris =
			{
				new Uri($"{blazorBase}/authentication/login-callback"),
				new Uri($"{blazorBase}/signin-oidc"),
			},
			PostLogoutRedirectUris =
			{
				new Uri($"{blazorBase}/authentication/logout-callback"),
			},
			Permissions =
			{
				OpenIddictConstants.Permissions.Endpoints.Authorization,
				OpenIddictConstants.Permissions.Endpoints.Token,
				OpenIddictConstants.Permissions.Endpoints.EndSession,
				OpenIddictConstants.Permissions.GrantTypes.AuthorizationCode,
				OpenIddictConstants.Permissions.GrantTypes.RefreshToken,
				OpenIddictConstants.Permissions.ResponseTypes.Code,
				OpenIddictConstants.Permissions.Scopes.Email,
				OpenIddictConstants.Permissions.Scopes.Profile,
				OpenIddictConstants.Permissions.Scopes.Roles,
				OpenIddictConstants.Permissions.Prefixes.Scope + OpenIddictConstants.Scopes.OfflineAccess,
				"scp:api",
				"scp:admin",
			},
			Requirements =
			{
				OpenIddictConstants.Requirements.Features.ProofKeyForCodeExchange,
			}
		};

		// The authorization code arrives in the query string and nothing else is permitted
		// (ASVS 10.4.12): the client is a browser application reading the callback URL, so
		// form_post would be a mode it never uses and fragment would put the code where the
		// browser logs and the Referer header can see it.
		ResponseModePolicy.Apply(blazorDescriptor, [OpenIddictConstants.ResponseModes.Query]);

		// The PKCE requirement above is what enforces PKCE for this client: there is no
		// server-wide switch any more (see PkcePolicy). Every seeded authorization-code
		// client must carry it.
		var blazorClient = await manager.FindByClientIdAsync(blazorClientId, cancellationToken);
		if (blazorClient is null)
			await manager.CreateAsync(blazorDescriptor, cancellationToken);
		else
			await manager.UpdateAsync(blazorClient, blazorDescriptor, cancellationToken);

		// ─── Seed Provisioning CLI Client (device authorization grant) ─────
		//
		// Tenant provisioning requires an interactive human administrator — a machine
		// identity is refused by design — so the scripts cannot use client credentials.
		// With the password grant gone, the device authorization grant is how a terminal
		// obtains a user's token: it shows a code, the human approves it in a browser, and
		// the script polls. No program ever handles the password.

		var cliClientId = configuration["OpenIddict:ProvisioningCliClient:ClientId"]
			?? "provisioning-cli";

		var cliDescriptor = new OpenIddictApplicationDescriptor
		{
			ClientId = cliClientId,
			// Public: a CLI on an operator's machine cannot keep a secret.
			ClientType = OpenIddictConstants.ClientTypes.Public,
			DisplayName = "Provisioning CLI",
			// Device flow: the user approves at /connect/verify, which is its own page and
			// names the client and the scopes there. This client holds no authorization
			// endpoint permission, so the consent flow in ConnectController.Authorize is
			// never reached for it; the value is set so the record says what it is rather
			// than leaving a reader to work out that it does not apply.
			ConsentType = OpenIddictConstants.ConsentTypes.Explicit,
			Permissions =
			{
				OpenIddictConstants.Permissions.Endpoints.DeviceAuthorization,
				OpenIddictConstants.Permissions.Endpoints.Token,
				OpenIddictConstants.Permissions.GrantTypes.DeviceCode,
				OpenIddictConstants.Permissions.Scopes.Email,
				OpenIddictConstants.Permissions.Scopes.Profile,
				OpenIddictConstants.Permissions.Scopes.Roles,
				"scp:admin",
			},
		};

		var cliClient = await manager.FindByClientIdAsync(cliClientId, cancellationToken);
		if (cliClient is null)
			await manager.CreateAsync(cliDescriptor, cancellationToken);
		else
			await manager.UpdateAsync(cliClient, cliDescriptor, cancellationToken);

		// ─── Seed Machine-to-Machine (M2M) Client ──────────────────────────

		var m2mClientId = configuration["OpenIddict:M2MClient:ClientId"]
			?? throw new InvalidOperationException("OpenIddict:M2MClient:ClientId is required.");
		var m2mSecret = configuration["OpenIddict:M2MClient:ClientSecret"]
			?? throw new InvalidOperationException(
				"""
				OpenIddict:M2MClient:ClientSecret is not configured.

				It is intentionally absent from appsettings.json: a client secret in the repository
				is a known secret. Supply it per environment.

				Locally:
				  cd src/AuthServer/AuthServer.API
				  dotnet user-secrets set "OpenIddict:M2MClient:ClientSecret" "$(openssl rand -base64 32)"

				Containers: set M2M_CLIENT_SECRET in .env (debug) or the secret store (staging).
				""");

		if (await manager.FindByClientIdAsync(m2mClientId, cancellationToken) is null)
		{
			await manager.CreateAsync(new OpenIddictApplicationDescriptor
			{
				ClientId = m2mClientId,
				ClientSecret = m2mSecret,
				ClientType = OpenIddictConstants.ClientTypes.Confidential,
				DisplayName = "Machine-to-Machine Client",
				// Client credentials: there is no user in the flow, so there is nobody to ask.
				// Implicit states that plainly, and this client has no authorization endpoint
				// permission either way.
				ConsentType = OpenIddictConstants.ConsentTypes.Implicit,
				Permissions =
				{
					OpenIddictConstants.Permissions.Endpoints.Token,
					OpenIddictConstants.Permissions.GrantTypes.ClientCredentials,
					"scp:api",
				}
			}, cancellationToken);
		}

		// ─── PKCE backfill ─────────────────────────────────────────────────
		// Puts the PKCE requirement on every existing authorization-code client that lacks
		// it: clients created before PKCE was required per client, or a conformance-test
		// client whose exemption is no longer allowed. Runs before the server starts
		// listening, so no request is ever served without it.

		var exemptionsAllowed = PkcePolicy.ExemptionsAllowed(configuration);
		var enforced = await PkcePolicy.EnforceAsync(manager, exemptionsAllowed, cancellationToken);

		var logger = scope.ServiceProvider.GetService<ILogger<OpenIddictSeeder>>();
		if (enforced.Count > 0)
			logger?.LogWarning("PKCE requirement added to {Count} client(s): {Clients}", enforced.Count, enforced);
		if (exemptionsAllowed)
			logger?.LogWarning("{Setting} is on: clients flagged PKCE-exempt may use the code grant without PKCE.",
				PkcePolicy.AllowExemptClientsKey);

		// ─── Consent and response-mode report (CR-23) ──────────────────────
		// Both controls fail quietly in the direction of permissiveness, and neither is
		// visible from outside: a client with implicit consent looks exactly like one whose
		// user happened to have consented already, and a client with no response-mode
		// allowlist looks exactly like one whose allowlist happens to permit what it asked
		// for. The admin API sets both on everything it creates and the descriptors above set
		// them on everything seeded, so anything named here is an application registered
		// before CR-23 — which is the only state where either is unset, and the only state
		// where somebody has to decide what it should be.
		await ReportConsentAsync(manager, logger, cancellationToken);
	}

	private static async Task ReportConsentAsync(
		IOpenIddictApplicationManager manager,
		ILogger<OpenIddictSeeder>? logger,
		CancellationToken ct)
	{
		if (logger is null) return;

		var neverPrompts = new List<string>();
		var unrestrictedModes = new List<string>();

		await foreach (var application in manager.ListAsync(cancellationToken: ct))
		{
			var clientId = await manager.GetClientIdAsync(application, ct) ?? "(no client id)";
			var clientType = await manager.GetClientTypeAsync(application, ct);
			var consentType = await manager.GetConsentTypeAsync(application, ct);

			if (ConsentPolicy.IsUnassuredClientWithoutConsent(clientType, consentType))
				neverPrompts.Add(clientId);

			// Only applications that can reach the authorization endpoint at all: a
			// client-credentials or device-flow client has no response mode to restrict, so
			// naming it here would be noise that trains the reader to skip the line.
			var permissions = await manager.GetPermissionsAsync(application, ct);
			if (permissions.Contains(OpenIddictConstants.Permissions.Endpoints.Authorization)
				&& ResponseModePolicy.Read(await manager.GetPropertiesAsync(application, ct)) is null)
			{
				unrestrictedModes.Add(clientId);
			}
		}

		if (neverPrompts.Count > 0)
		{
			logger.LogWarning(
				"Consent: {Count} public client(s) never prompt the user — {Clients}. A public "
				+ "client cannot prove which application it is, so ASVS 5.0 10.7.1 asks for an "
				+ "explicit prompt; this is intended only for first-party applications such as "
				+ "this server's own admin UI.",
				neverPrompts.Count, string.Join(", ", neverPrompts));
		}

		if (unrestrictedModes.Count > 0)
		{
			logger.LogWarning(
				"Response modes: {Count} client(s) using the authorization endpoint have no "
				+ "response_mode allowlist and may use any mode the server supports — "
				+ "{Clients}. Registered before CR-23; set responseModes through "
				+ "/api/admin/oidc-apps to restrict them (ASVS 5.0 10.4.12).",
				unrestrictedModes.Count, string.Join(", ", unrestrictedModes));
		}
	}

	public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;

	private static async Task EnsureRoleAsync(
		RoleManager<IdentityRole<Guid>> roleManager,
		string name,
		CancellationToken ct)
	{
		if (!await roleManager.RoleExistsAsync(name))
			await roleManager.CreateAsync(new IdentityRole<Guid>(name));
	}

	/// <summary>
	/// The resource is the audience (<c>aud</c>) of every token granted this scope. Give each
	/// application its own, so a token minted for one API is not audience-valid at another —
	/// a single shared resource makes audience validation decorative.
	/// </summary>
	private static async Task EnsureScopeAsync(
		IOpenIddictScopeManager manager,
		string name,
		string displayName,
		string resource,
		CancellationToken ct)
	{
		if (await manager.FindByNameAsync(name, ct) is null)
		{
			await manager.CreateAsync(new OpenIddictScopeDescriptor
			{
				Name = name,
				DisplayName = displayName,
				Resources = { resource }
			}, ct);
		}
	}
}
