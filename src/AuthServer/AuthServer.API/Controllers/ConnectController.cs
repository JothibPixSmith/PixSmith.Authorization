using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using PixSmith.Authorization.API.Models;
using PixSmith.Authorization.API.Security;
using Microsoft.AspNetCore.Mvc;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using PixSmith.Authorization.Services;
using PixSmith.Authorization.Infrastructure.OpenIddict;
using PixSmith.Authorization.Services.Interfaces;
using System.Security.Claims;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.API.Controllers;

[ApiExplorerSettings(IgnoreApi = true)]
public sealed class ConnectController(
	IConnectService connectService,
	IConsentService consentService,
	IAntiforgery antiforgery,
	IDataProtectionProvider dataProtection,
	ILogger<ConnectController> logger,
	Microsoft.Extensions.Options.IOptions<RefreshTokenOptions> refreshTokens,
	TimeProvider clock) : Controller
{
	// ─── Authorization Endpoint ───────────────────────────────────────────────

	[HttpGet("~/connect/authorize")]
	[HttpPost("~/connect/authorize")]
	public async Task<IActionResult> Authorize()
	{
		var request = HttpContext.GetOpenIddictServerRequest()
			?? throw new InvalidOperationException("OpenIddict request not found.");

		var result = await HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);

		if (!result.Succeeded)
		{
			return Challenge(
				authenticationSchemes: IdentityConstants.ApplicationScheme,
				properties: new AuthenticationProperties
				{
					RedirectUri = Request.PathBase + Request.Path + QueryString.Create(
						Request.HasFormContentType
							? Request.Form.ToList()
							: Request.Query.ToList())
				});
		}

		var user = await connectService.FindUserByIdentityPrincipalAsync(result.Principal!);
		if (user is null) throw new InvalidOperationException("User not found.");

		var organization = (string?)request.GetParameter("organization");

		var decision = await connectService.AuthorizeTenantAccessAsync(
			user, request.ClientId, organization);

		if (!decision.IsAllowed)
		{
			return Forbid(new AuthenticationProperties(new Dictionary<string, string?>
			{
				[OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.AccessDenied,
				[OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = decision.Error,
			}), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
		}

		// ── CR-23: consent (ASVS 5.0 10.7.1, 10.7.2) ────────────────────────────
		// Up to here the endpoint checked the session and the company and signed straight in,
		// so every client received a code without the user ever being asked. What happens now
		// depends on the client's consent type and the request's prompt; the table lives in
		// ConsentPolicy.
		//
		// Note the order: the company check above runs first, and runs again on the POST leg
		// because this method *is* the POST leg. A user must not be shown a consent page for
		// access the tenancy policy would refuse anyway — and acceptance must not be a way
		// around a membership revoked between the two requests.

		var subject = user.Id.ToString();

		var evaluation = await consentService.EvaluateAsync(
			request.ClientId!, subject, request.GetScopes(),
			promptNone: request.HasPromptValue(PromptValues.None),
			promptConsent: request.HasPromptValue(PromptValues.Consent));

		if (evaluation.Outcome == ConsentOutcome.ConsentRequired)
		{
			// prompt=none means "do not interact with the user" (OIDC Core §3.1.2.6), so the
			// one thing that may not happen here is a page. Also the answer for a client whose
			// consent is recorded externally and has none stored: this server may neither ask
			// on another's behalf nor assume.
			return Forbid(new AuthenticationProperties(new Dictionary<string, string?>
			{
				[OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.ConsentRequired,
				[OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] =
					"The user has not consented to this request and could not be asked.",
			}), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
		}

		var authorizationId = evaluation.AuthorizationId;

		// Set only on the leg that answers a consent page; null everywhere else, where the
		// request's own scopes are the scopes (nobody was asked, or the grant is stored).
		string[]? consentedScopes = null;

		if (evaluation.Outcome == ConsentOutcome.Prompt)
		{
			// A POST carrying the consent field is the answer to the page below. Anything else
			// — including a legitimate form_post authorization request — is a request that has
			// not been answered yet, so it gets the page.
			if (!TryReadConsentDecision(out var accepted))
			{
				return View("Consent", BuildConsentModel(
					evaluation, subject, user.Email, decision.Context?.Name));
			}

			// Antiforgery is validated here rather than with [ValidateAntiForgeryToken] on the
			// action: POST /connect/authorize is also a protocol request (form_post
			// authorization requests, OAuth 2.0 Form Post Response Mode), and those carry no
			// token. Validating the attribute's way would refuse them. So only the consent
			// branch is checked — the branch that is a state change driven by a form.
			try
			{
				await antiforgery.ValidateRequestAsync(HttpContext);
			}
			catch (AntiforgeryValidationException)
			{
				// Not redirected to the client: the request is not established as the user's,
				// so there is nobody to answer on their behalf.
				return BadRequest(new ProblemDetails
				{
					Title = "The consent form has expired.",
					Detail = "Start the sign-in again from the application.",
					Status = StatusCodes.Status400BadRequest,
				});
			}

			if (!accepted)
			{
				// A denial is an answer, and the client is told so with its own state attached
				// (RFC 6749 §4.1.2.1) rather than left waiting on a redirect that never comes.
				// Deliberately before the ticket check: refusing is always allowed, and a
				// stale page must not leave the client hanging when the user said no.
				return Forbid(new AuthenticationProperties(new Dictionary<string, string?>
				{
					[OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.AccessDenied,
					[OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] =
						"The user denied the request.",
				}), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
			}

			// ── CR-24 ───────────────────────────────────────────────────────
			// Accepted — but accepted to *what*? Everything checked so far says the POST is a
			// request this client could legitimately have made; nothing yet says it is the
			// request the page was rendered for. The ticket does, and the scopes it yields are
			// the ones granted, so the page and the grant cannot disagree.
			var redemption = ConsentTicket.Redeem(
				ConsentTicket.CreateProtector(dataProtection),
				Request.Form[ConsentTicket.FieldName],
				subject,
				Request.Form.SelectMany(field => field.Value.Select(
					value => new KeyValuePair<string, string>(field.Key, value ?? string.Empty))),
				out consentedScopes);

			if (redemption != ConsentTicket.Refusal.None)
			{
				logger.LogWarning(
					"Consent POST for {ClientId} refused: {Refusal}. The submitted request is "
					+ "not the one the consent page was rendered for.",
					request.ClientId, redemption);

				// Answered here rather than redirected, for the same reason the antiforgery
				// failure is: a request that does not match its own consent page is not
				// established as the user's answer, so there is nobody to answer for.
				return BadRequest(RefusalDetails(redemption));
			}

			authorizationId = await consentService.GrantAsync(
				request.ClientId!, subject, consentedScopes) ?? authorizationId;
		}

		var identity = await connectService.BuildIdentityAsync(
			user, consentedScopes ?? [.. request.GetScopes()], request.ClientId, decision.Context);

		// Attaching the authorization is what ties the issued code to the stored consent, so
		// revoking the authorization later revokes the tokens that came from it.
		if (!string.IsNullOrEmpty(authorizationId))
			identity.SetAuthorizationId(authorizationId);

		return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
	}

	/// <summary>
	/// Reads the consent page's answer. Returns false when this request is not an answer to it
	/// at all. Anything other than "accept" counts as a refusal: a decision this consequential
	/// is not inferred from a value nobody recognises.
	/// </summary>
	private bool TryReadConsentDecision(out bool accepted)
	{
		accepted = false;

		if (!HttpMethods.IsPost(Request.Method) || !Request.HasFormContentType) return false;
		if (!Request.Form.TryGetValue("consent", out var value)) return false;

		accepted = string.Equals(value.ToString(), "accept", StringComparison.Ordinal);
		return true;
	}

	/// <summary>
	/// Turns a ticket refusal into the answer the user sees. Three outcomes, one wording for
	/// two of them: a stale ticket and a missing one are both "start again", and that is also
	/// what the user should do. A mismatch says so plainly instead — it is not a timing
	/// problem and telling somebody to retry would send them round the same loop.
	/// </summary>
	private static ProblemDetails RefusalDetails(ConsentTicket.Refusal refusal) => refusal switch
	{
		ConsentTicket.Refusal.ScopeChanged or
		ConsentTicket.Refusal.RequestChanged or
		ConsentTicket.Refusal.WrongSubject => new ProblemDetails
		{
			Title = "This is not the request you were asked about.",
			Detail =
				"The details submitted do not match the consent page they came from, so "
				+ "nothing was granted. Start the sign-in again from the application.",
			Status = StatusCodes.Status400BadRequest,
		},

		_ => new ProblemDetails
		{
			Title = "The consent form has expired.",
			Detail = "Start the sign-in again from the application.",
			Status = StatusCodes.Status400BadRequest,
		},
	};

	private ConsentModel BuildConsentModel(
		ConsentEvaluation evaluation, string subject, string? userName, string? organizationName)
	{
		var parameters = ConsentTicket.RequestParameters(
				(Request.HasFormContentType ? Request.Form.ToList() : Request.Query.ToList())
					.SelectMany(p => p.Value.Select(
						v => new KeyValuePair<string, string>(p.Key, v ?? string.Empty))))
			.ToList();

		return new()
		{
			DisplayName = evaluation.Prompt.DisplayName,
			ClientId = evaluation.Prompt.ClientId,
			Scopes = evaluation.Prompt.Scopes,
			UserName = userName,
			OrganizationName = organizationName,
			// Sealed over exactly the fields the form will re-post, which is why both come
			// from the same filtered list rather than being gathered twice.
			Ticket = ConsentTicket.Issue(
				ConsentTicket.CreateProtector(dataProtection), subject, parameters,
				clock.GetUtcNow()),
			Parameters = parameters,
		};
	}

	// ─── Token Endpoint ───────────────────────────────────────────────────────

	[HttpPost("~/connect/token")]
	[EnableRateLimiting(RateLimiting.AuthPolicy)]
	public async Task<IActionResult> Exchange()
	{
		var request = HttpContext.GetOpenIddictServerRequest()
			?? throw new InvalidOperationException("OpenIddict request not found.");

		if (request.IsAuthorizationCodeGrantType()
			|| request.IsRefreshTokenGrantType()
			|| request.IsDeviceCodeGrantType())
		{
			var principal = (await HttpContext.AuthenticateAsync(
				OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal;

			var user = await connectService.FindUserBySubjectAsync(principal!.GetClaim(Claims.Subject)!);
			if (user is null)
				return Forbid(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

			// The company travels in the principal; passing the client id lets any
			// application-scoped roles be re-resolved for this client.
			// Re-evaluated on every refresh. A membership revoked since the original
			// authorization takes effect here rather than at token expiry.
			var organization = principal!.FindFirst("org_id")?.Value;
			var decision = await connectService.AuthorizeTenantAccessAsync(
				user, request.ClientId, organization);

			if (!decision.IsAllowed)
			{
				return Forbid(new AuthenticationProperties(new Dictionary<string, string?>
				{
					[OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.AccessDenied,
					[OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = decision.Error,
				}), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
			}

			var identity = await connectService.RefreshIdentityAsync(
				user, principal!, request.ClientId, decision.Context);

			// ── CR-8 ────────────────────────────────────────────────────────
			// The chain of refresh tokens gets an absolute deadline, counted from the grant
			// that started it and carried on the principal. Without it every refresh issued a
			// token whose lifetime started over, so a client that kept refreshing never had to
			// authenticate again — and nor did a thief who kept using a stolen refresh token.
			// Applies to this first exchange too: that is where the deadline is stamped.
			var chain = RefreshTokenPolicy.Evaluate(
				principal!, clock.GetUtcNow(), refreshTokens.Value);

			if (chain.Expired)
			{
				return Forbid(new AuthenticationProperties(new Dictionary<string, string?>
				{
					[OpenIddictServerAspNetCoreConstants.Properties.Error] = Errors.InvalidGrant,
					[OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] =
						"This authorization has reached its maximum lifetime. Sign in again.",
				}), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
			}

			RefreshTokenPolicy.Apply(identity, chain);

			var refreshed = new ClaimsPrincipal(identity);
			refreshed.SetRefreshTokenLifetime(chain.Lifetime);

			return SignIn(refreshed, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
		}

		if (request.IsClientCredentialsGrantType())
		{
			var identity = await connectService.BuildClientCredentialsIdentityAsync(
				request.ClientId!, request.GetScopes());
			return SignIn(new ClaimsPrincipal(identity), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
		}

		throw new InvalidOperationException($"Unsupported grant type: {request.GrantType}");
	}

	// ─── End-User Verification (device authorization grant) ──────────────────
	//
	// Where the human approves a device-flow request. The device never sees the password:
	// it polls the token endpoint while the person authenticates here in a browser. That is
	// what lets the password grant be removed without leaving non-browser callers — the
	// provisioning scripts — unable to obtain a user's token.

	[HttpGet("~/connect/verify")]
	public async Task<IActionResult> Verify()
	{
		var request = HttpContext.GetOpenIddictServerRequest()
			?? throw new InvalidOperationException("OpenIddict request not found.");

		// Sign in first: approving a device must be an authenticated act.
		var cookie = await HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);
		if (!cookie.Succeeded)
		{
			return Challenge(
				authenticationSchemes: IdentityConstants.ApplicationScheme,
				properties: new AuthenticationProperties
				{
					RedirectUri = Request.PathBase + Request.Path + QueryString.Create(
						Request.HasFormContentType ? Request.Form.ToList() : Request.Query.ToList())
				});
		}

		// No code yet: let them type the one the device displayed.
		if (string.IsNullOrEmpty(request.UserCode))
			return View("Verify", new VerifyModel());

		// OpenIddict resolves the user code to the principal stored for that device request.
		var device = await HttpContext.AuthenticateAsync(
			OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

		if (!device.Succeeded)
		{
			return View("Verify", new VerifyModel
			{
				UserCode = request.UserCode,
				Error = "That code is not valid, or it has expired. Check the device and try again.",
			});
		}

		return View("Verify", new VerifyModel
		{
			UserCode = request.UserCode,
			ClientId = device.Principal!.GetClaim(Claims.ClientId) ?? request.ClientId,
			Scope = string.Join(" ", device.Principal!.GetScopes()),
		});
	}

	[HttpPost("~/connect/verify")]
	[ValidateAntiForgeryToken]
	public async Task<IActionResult> VerifyAccept([FromForm] VerifyModel model)
	{
		var cookie = await HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);
		if (!cookie.Succeeded)
			return Challenge(IdentityConstants.ApplicationScheme);

		var user = await connectService.FindUserByIdentityPrincipalAsync(cookie.Principal!);
		if (user is null) throw new InvalidOperationException("User not found.");

		var device = await HttpContext.AuthenticateAsync(
			OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

		if (!device.Succeeded)
		{
			return View("Verify", new VerifyModel
			{
				UserCode = model.UserCode,
				Error = "That code is not valid, or it has expired. Check the device and try again.",
			});
		}

		var clientId = device.Principal!.GetClaim(Claims.ClientId);

		// The same tenancy decision every other grant makes. Approving at a browser must not
		// be a way around a membership or subscription the policy would refuse.
		var decision = await connectService.AuthorizeTenantAccessAsync(
			user, clientId, (string?)device.Principal!.GetClaim("org_id"));

		if (!decision.IsAllowed)
		{
			return View("Verify", new VerifyModel
			{
				UserCode = model.UserCode,
				ClientId = clientId,
				Error = decision.Error,
			});
		}

		var identity = await connectService.BuildIdentityAsync(
			user, device.Principal!.GetScopes(), clientId, decision.Context);

		// Signing in here is what marks the device code redeemable; the waiting device's next
		// poll of the token endpoint then succeeds.
		return SignIn(new ClaimsPrincipal(identity),
			new AuthenticationProperties { RedirectUri = "/connect/verify/done" },
			OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
	}

	[HttpGet("~/connect/verify/done")]
	public IActionResult VerifyDone() => View("VerifyDone");

	// ─── UserInfo Endpoint ────────────────────────────────────────────────────

	[Authorize(AuthenticationSchemes = OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)]
	// OIDC Core §5.3.1: the UserInfo endpoint must accept both GET and POST.
	[HttpGet("~/connect/userinfo")]
	[HttpPost("~/connect/userinfo")]
	public async Task<IActionResult> UserInfo()
	{
		var subject = User.GetClaim(Claims.Subject);
		if (subject is null)
			return Challenge(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

		var userInfo = await connectService.GetUserInfoAsync(subject);
		return userInfo is null
			? Challenge(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)
			: Ok(userInfo);
	}

	// ─── Logout Endpoint ──────────────────────────────────────────────────────

	[HttpGet("~/connect/logout")]
	public async Task<IActionResult> Logout()
	{
		var request = HttpContext.GetOpenIddictServerRequest()
			?? throw new InvalidOperationException("OpenIddict request not found.");

		// A valid id_token_hint means the relying party named the session it wants ended, so
		// honour it without interrupting the user.
		//
		// Without one, this is just a URL. Any site can navigate a signed-in user's browser
		// to it and end their SSO session — logging them out of every application at once.
		// That is a nuisance rather than a breach, but it is still an unauthenticated state
		// change driven from another origin, so it gets confirmed.
		// Both halves matter. AuthenticateAsync succeeds trivially when the request carried no
		// hint at all, so presence is checked first; the authenticate call then decides whether
		// the hint that *was* sent is actually valid.
		var hinted = !string.IsNullOrEmpty(request.IdTokenHint);

		var hint = hinted
			? await HttpContext.AuthenticateAsync(
				OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)
			: null;

		if (!hinted || hint?.Succeeded != true || hint.Principal is null)
		{
			return View("Logout", new LogoutModel
			{
				ClientId = request.ClientId,
				PostLogoutRedirectUri = request.PostLogoutRedirectUri,
				State = request.State,
			});
		}

		return await SignOutEverywhereAsync();
	}

	/// <summary>
	/// The confirmed leg. Reached from the page above, or directly by a relying party that
	/// prefers POST — the end-session endpoint accepts both.
	/// </summary>
	[HttpPost("~/connect/logout")]
	[ValidateAntiForgeryToken]
	public Task<IActionResult> LogoutPost() => SignOutEverywhereAsync();

	private async Task<IActionResult> SignOutEverywhereAsync()
	{
		await connectService.SignOutAsync();

		// RedirectUri is only a fallback: when the request carried a valid
		// post_logout_redirect_uri, OpenIddict redirects there instead.
		return SignOut(
			authenticationSchemes: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
			properties: new AuthenticationProperties { RedirectUri = "/" });
	}
}
