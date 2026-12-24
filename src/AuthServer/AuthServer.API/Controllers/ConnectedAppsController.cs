using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using PixSmith.Authorization.API.Models;
using PixSmith.Authorization.Services.Interfaces;

namespace PixSmith.Authorization.API.Controllers;

/// <summary>
/// "Connected apps" — the user's own review and revocation surface (CR-25 / ASVS 5.0 10.7.3,
/// 10.4.9). Server-rendered, no JavaScript, behind the Identity cookie, under <c>/Account</c>
/// so it picks up the strict CSP that prefix already carries (see <c>SecurityHeaders</c>).
/// </summary>
[ApiExplorerSettings(IgnoreApi = true)]
[Authorize(AuthenticationSchemes = CookieScheme)]
public sealed class ConnectedAppsController(
	UserManager<IdentityUser<Guid>> userManager,
	IConnectedAppsService connectedApps,
	IAuditService audit,
	IOptions<OpenIddictServerOptions> serverOptions,
	ILogger<ConnectedAppsController> logger) : Controller
{
	/// <summary>
	/// <c>IdentityConstants.ApplicationScheme</c> spelled out, because an attribute argument
	/// has to be a constant and that is a static readonly field. Naming the scheme is not
	/// optional here: the default authenticate scheme on this server is token validation, so
	/// an unqualified <c>[Authorize]</c> would ask the wrong handler. The two are asserted
	/// equal by <c>ConnectedAppsTests</c>, since a rename upstream would otherwise turn this
	/// page into a 500 at runtime and say nothing at build time.
	/// </summary>
	public const string CookieScheme = "Identity.Application";

	private const string MessageKey = "ConnectedAppsMessage";

	[HttpGet("~/Account/Apps")]
	public async Task<IActionResult> Index(CancellationToken ct)
	{
		if (await CurrentUserAsync() is not { } user) return Challenge(IdentityConstants.ApplicationScheme);

		return View(new ConnectedAppsModel
		{
			Apps = await connectedApps.ListAsync(user.Id.ToString(), ct),
			UserName = user.Email,
			Message = TempData[MessageKey] as string,
			AccessTokenLifetime = serverOptions.Value.AccessTokenLifetime,
		});
	}

	/// <summary>
	/// Withdraws one application's access. The form carries nothing but the client id — see
	/// <see cref="IConnectedAppsService.RevokeAsync"/> for why that is not an authorization id,
	/// and why an unknown or unauthorized client is answered identically to a successful
	/// revoke.
	/// </summary>
	[HttpPost("~/Account/Apps/Revoke")]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> Revoke(
		[FromForm(Name = "client_id")] string? clientId, CancellationToken ct)
	{
		if (await CurrentUserAsync() is not { } user) return Challenge(IdentityConstants.ApplicationScheme);

		var revoked = await connectedApps.RevokeAsync(user.Id.ToString(), clientId ?? string.Empty, ct);

		// One audit line per attempt, whatever it found. Counts and identifiers only: a token
		// value in the audit log is a credential in the audit log.
		await audit.RecordAsync(
			"account.connected-app.revoked",
			$"User {user.Id} revoked client '{clientId}': {revoked.Authorizations} authorization(s), "
			+ $"{revoked.Tokens} token(s).",
			ct);

		logger.LogInformation(
			"User {UserId} revoked client {ClientId}: {Authorizations} authorization(s), {Tokens} token(s).",
			user.Id, clientId, revoked.Authorizations, revoked.Tokens);

		TempData[MessageKey] = "Access removed. The application will have to ask for your "
			+ "permission again the next time you sign in to it.";

		return RedirectToAction(nameof(Index));
	}

	/// <summary>
	/// The "modify" of 10.7.3: keeps the ticked scopes and drops the rest. The submitted list
	/// can only ever narrow — it is intersected with what the user actually granted, so a
	/// hand-edited form naming a scope they never consented to adds nothing.
	/// </summary>
	[HttpPost("~/Account/Apps/Update")]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> Update(
		[FromForm(Name = "client_id")] string? clientId,
		[FromForm(Name = "scope")] string[]? scopes,
		CancellationToken ct)
	{
		if (await CurrentUserAsync() is not { } user) return Challenge(IdentityConstants.ApplicationScheme);

		var narrowed = await connectedApps.NarrowAsync(
			user.Id.ToString(), clientId ?? string.Empty, scopes ?? [], ct);

		await audit.RecordAsync(
			"account.connected-app.narrowed",
			$"User {user.Id} narrowed client '{clientId}' to [{string.Join(' ', scopes ?? [])}]: "
			+ $"{narrowed.Authorizations} authorization(s), {narrowed.Tokens} token(s) withdrawn.",
			ct);

		logger.LogInformation(
			"User {UserId} narrowed client {ClientId}: {Authorizations} authorization(s), "
			+ "{Tokens} token(s) withdrawn.",
			user.Id, clientId, narrowed.Authorizations, narrowed.Tokens);

		TempData[MessageKey] = narrowed.Authorizations == 0 && narrowed.Tokens == 0
			? "Nothing changed — the permissions you kept are the ones the application already had."
			: "Permissions updated. The application has to sign you in again, and will ask for "
				+ "your permission if it needs anything you removed.";

		return RedirectToAction(nameof(Index));
	}

	/// <summary>
	/// Read explicitly from the Identity cookie. The cookie is not the default authenticate
	/// scheme on this server — the default points at token validation — so although the
	/// <c>[Authorize]</c> attribute above names the scheme and therefore populates
	/// <c>User</c>, reading it through the scheme by name is what keeps this correct if the
	/// attribute is ever changed. <c>LoginController.LogoutEverywhere</c> learned this the
	/// hard way, where getting it wrong revoked nothing and said so silently.
	/// </summary>
	private async Task<IdentityUser<Guid>?> CurrentUserAsync()
	{
		var cookie = await HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);

		return cookie.Succeeded && cookie.Principal is not null
			? await userManager.GetUserAsync(cookie.Principal)
			: null;
	}
}
