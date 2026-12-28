using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using Microsoft.OpenApi;
using PixSmith.Authorization.API;
using PixSmith.Authorization.API.Security;
using PixSmith.Authorization.DataContext;
using PixSmith.Authorization.Services;
using Serilog;

var builder = WebApplication.CreateBuilder(args);

// Kestrel announces `Server: Kestrel` on every response. The TLS proxy overwrites it with
// its own, so this only shows on a deployment that exposes the app directly — but a header
// naming the stack is reconnaissance and nothing reads it, so it costs nothing to drop.
// The proxy's own banner is suppressed with `server_tokens off;`; see staging/nginx.conf.
builder.WebHost.ConfigureKestrel(options => options.AddServerHeader = false);

// ─── Logging ─────────────────────────────────────────────────────────────────

Log.Logger = new LoggerConfiguration()
	.ReadFrom.Configuration(builder.Configuration)
	.Enrich.FromLogContext()
	.WriteTo.Console()
	.CreateLogger();

builder.Host.UseSerilog();

// ─── Services ─────────────────────────────────────────────────────────────────

builder.Services.AddInfrastructure(builder.Configuration, builder.Environment);
builder.Services.AddHostedService<AdminUserSeeder>(); // runs after OpenIddictSeeder (registration order)

// Must be last: the backfill enumerates the users and clients the two seeders above create.
builder.Services.AddHostedService<TenantBackfillSeeder>();


// Controllers + Swagger.
// Views are needed for the server-rendered login page that backs /connect/authorize.
builder.Services.AddControllersWithViews()
	// Refuses a NUL character in any string on any request DTO, for every endpoint that
	// takes a JSON body. See NulRejectingStringConverter; NulByteGuard below covers the
	// path, query string and form, which model binding never reaches.
	.AddJsonOptions(options => options.JsonSerializerOptions.Converters.Add(
		new PixSmith.Authorization.API.Security.NulRejectingStringConverter()));
builder.Services.AddAuthRateLimiting(builder.Configuration);
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
	c.SwaggerDoc("v1", new() { Title = "AuthServer API", Version = "v1" });
	c.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme()
	{
		Type = SecuritySchemeType.Http,
		Scheme = "bearer",
		BearerFormat = "JWT",
		Description = "Enter your bearer token"
	});
	c.AddSecurityRequirement(document => new OpenApiSecurityRequirement
	{
		[new OpenApiSecuritySchemeReference("Bearer", document)] = new List<string>()
	});
});

// ─── App Pipeline ─────────────────────────────────────────────────────────────

var app = builder.Build();

// Migrate and seed database on startup
using (var scope = app.Services.CreateScope())
{
	var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
	await db.Database.MigrateAsync();
}

// Read the breached-password list now rather than on the first registration. It is a
// singleton, so resolving it here forces the file open: a missing or empty list throws, and
// startup is where that has to surface — not in the middle of someone choosing a password,
// and never by silently accepting every password instead.
{
	var commonPasswords = app.Services
		.GetRequiredService<PixSmith.Authorization.Services.Security.CommonPasswordList>();

	if (commonPasswords.Enabled)
	{
		app.Logger.LogInformation(
			"Breached-password check active: {Count} entries from {Source}.",
			commonPasswords.Count, commonPasswords.Source);
	}
	else
	{
		app.Logger.LogWarning(
			"Breached-password check is disabled; Identity:Password:CommonPasswords:Enabled is "
			+ "false. Passwords such as Password1! will be accepted.");
	}
}

// Same reason, one line later: Identity:PasswordResetTokenSeconds is validated when these
// options are first built, and that has to be now rather than the first time somebody forgets
// their password — a reset that fails because of a configuration error is indistinguishable,
// from the outside, from a reset that fails because the token was forged.
{
	var resetTokens = app.Services.GetRequiredService<
		IOptions<PixSmith.Authorization.Services.Security.PasswordResetTokenProviderOptions>>()
		.Value;

	app.Logger.LogInformation(
		"Password-reset links expire after {Lifetime}.", resetTokens.TokenLifespan);
}

// The signing key's size, said out loud at startup. Raising it in a generator script re-keys
// nothing by itself -- every one of these scripts creates a certificate only when the file is
// missing -- so a stack that was never re-keyed goes on signing with the old key and looks no
// different from outside. This is the line that tells you which you have.
{
	var serverOptions = app.Services
		.GetRequiredService<IOptions<OpenIddictServerOptions>>().Value;

	// SigningCredentials is already sorted at this point: OpenIddict orders it in its own
	// PostConfigure and signs with First(), so index 0 is the key that signs and everything
	// after it is published for verification only. Reading the list rather than the
	// configuration is the whole point -- the configuration says which certificate was named
	// `Signing`, and that is not what decides.
	for (var i = 0; i < serverOptions.SigningCredentials.Count; i++)
	{
		var credential = serverOptions.SigningCredentials[i];
		var notAfter = (credential.Key as X509SecurityKey)?.Certificate.NotAfter;

		// A key whose NotBefore has not passed is labelled as such, because it is the one case
		// where the list order is not the whole story: OpenIddict demotes it today and will
		// promote it once it is valid, but only at the next restart, since the sort is a
		// one-shot PostConfigure. Seeing this line is the reminder that a restart is the
		// switchover step of a pre-published rollover.
		var notBefore = (credential.Key as X509SecurityKey)?.Certificate.NotBefore;
		var role = notBefore > DateTime.Now
			? $"published, not valid until {notBefore:yyyy-MM-dd}"
			: i == 0 ? "signs" : "published for verification only";

		app.Logger.LogInformation(
			"Token signing key [{Role}]: {Algorithm}, {KeySize} bits, kid {Kid}, expires {NotAfter}.",
			role,
			credential.Algorithm,
			credential.Key.KeySize,
			credential.Key.KeyId ?? "none",
			notAfter?.ToString("yyyy-MM-dd") ?? "n/a");
	}

	// Worth saying plainly, because it is the way a rollover goes wrong: among valid X.509
	// keys OpenIddict signs with the one whose certificate expires LAST, so a replacement
	// issued with a nearer expiry than the key it replaces never takes over.
	if (serverOptions.SigningCredentials.Count > 1)
	{
		app.Logger.LogInformation(
			"{Count} signing keys are published; the one that signs is the valid certificate " +
			"with the furthest expiry, which is OpenIddict's own ordering and not the order " +
			"they are configured in.",
			serverOptions.SigningCredentials.Count);
	}
}

// The provisioning trust anchor, said out loud: how many keys can sign, what curve each one
// is on, and whether that is enough to meet the quorum. Every failure mode of this control is
// silent from the outside, because it fails closed — a key that cannot be parsed, is on a
// curve the server will not accept, or has expired simply does not count, and the request is
// refused in the same words a forged signature gets. That reads as a signing-script bug and
// sends the reader to the wrong place.
//
// Deliberately a warning and not a startup failure: tenant provisioning being unavailable is
// not a reason to take the whole authorization server down, and the no-keys state is already
// a supported one (it is the fail-closed default).
{
	var provisioning = app.Services
		.GetRequiredService<IOptions<PixSmith.Authorization.Services.TenantProvisioningOptions>>()
		.Value;

	var usable = provisioning.UsableKeys(DateTimeOffset.UtcNow);
	var curves = usable
		.Select(key => (key.KeyId, Curve: PixSmith.Authorization.Services
			.ProvisioningSignature.CurveOf(key.PublicKey)))
		.ToList();

	// Key ids and curves only. The holder is a named human and this log is not the audit
	// trail, which records the name where it belongs.
	var rejected = curves.Where(k => k.Curve is null).Select(k => k.KeyId).ToList();
	var legacy = curves.Where(k => k.Curve == "P-256").Select(k => k.KeyId).ToList();
	var signable = curves.Count - rejected.Count;

	app.Logger.LogInformation(
		"Tenant provisioning: {Signable} of {Enrolled} enrolled keys can sign ({Curves}); "
		+ "{Required} signatures required.",
		signable, provisioning.Keys.Count,
		curves.Count == 0
			? "none"
			: string.Join(", ", curves.Select(k => $"{k.KeyId}={k.Curve ?? "unusable"}")),
		provisioning.RequiredSignatures);

	if (rejected.Count > 0)
	{
		app.Logger.LogWarning(
			"Tenant provisioning: {Count} enrolled key(s) cannot be used and will never count "
			+ "toward the quorum — {Keys}. Each is unparseable or on a curve this server does "
			+ "not accept (P-256 and P-384 only).",
			rejected.Count, string.Join(", ", rejected));
	}

	if (signable < provisioning.RequiredSignatures)
	{
		app.Logger.LogWarning(
			"Tenant provisioning is unavailable: {Signable} usable key(s) against a quorum of "
			+ "{Required}. Every mutating tenant request will be refused. This is the intended "
			+ "fail-closed behaviour when keys are missing, not a bug to work around.",
			signable, provisioning.RequiredSignatures);
	}

	if (legacy.Count > 0)
	{
		app.Logger.LogWarning(
			"Tenant provisioning: {Count} key(s) still on P-256 — {Keys}. P-384 is preferred; "
			+ "see docs/TENANT-PROVISIONING.md for the key-by-key rollover.",
			legacy.Count, string.Join(", ", legacy));
	}
}

// The token lifetimes actually in force, read from the built options rather than from
// configuration — the options carry OpenIddict's default when nothing configured one, and a
// line that only printed what was configured would say nothing at all on the deployment where
// the number matters most. A short lifetime is a staging convenience, so it is said as a
// warning: it is the one line that distinguishes a stack still running a test lifetime from
// one that was restarted without it.
{
	var serverOptions = app.Services
		.GetRequiredService<IOptions<OpenIddictServerOptions>>().Value;

	var message = "Token lifetimes: access {AccessToken}, authorization code {Code}, "
		+ "identity token {IdentityToken}, device code {DeviceCode}.";
	object?[] values =
	[
		serverOptions.AccessTokenLifetime, serverOptions.AuthorizationCodeLifetime,
		serverOptions.IdentityTokenLifetime, serverOptions.DeviceCodeLifetime
	];

	if (PixSmith.Authorization.API.Security.TokenLifetimes.AnyConfigured(app.Configuration))
	{
		app.Logger.LogWarning(
			message + " Access-token and/or authorization-code lifetimes are configured and are "
			+ "NOT OpenIddict's defaults; production leaves them unset.", values);
	}
	else
	{
		app.Logger.LogInformation(message, values);
	}
}

if (app.Environment.IsDevelopment())
{
	app.UseSwagger();
	app.UseSwaggerUI();
}

// First, so every later decision (HSTS, OpenIddict's HTTPS requirement, request logging)
// sees the original scheme and client IP — from trusted proxies only.
app.UseForwardedHeaders();

app.UseSecurityHeaders();

if (app.Environment.IsDevelopment())
{
	// Local `dotnet run` listens on both https://localhost:7100 and http://localhost:7101;
	// this sends the http one to https. Production has no plain-HTTP listener to redirect:
	// the reverse proxy owns that, and OpenIddict rejects any non-HTTPS protocol request.
	app.UseHttpsRedirection();
}
else
{
	// Only emitted on HTTPS responses, so it relies on the forwarded scheme above.
	app.UseHsts();
}

// Before the static files, the router and the endpoints: a NUL character cannot be a
// legitimate part of any input here, and letting one through meant a 500 out of the
// database driver. Deliberately ahead of UseRateLimiter — rejecting here costs a string
// scan and no database round trip, so it is cheaper than the bucket that would meter it.
app.UseNulByteGuard();

app.UseBlazorFrameworkFiles();
app.UseStaticFiles();
app.UseSerilogRequestLogging();

// Explicit UseRouting so the endpoint — and therefore its [EnableRateLimiting] policy — is
// already selected when the limiter runs. Before authentication, so an unauthenticated flood
// is rejected without doing password-hashing work first.
app.UseRouting();
app.UseRateLimiter();

// Before the endpoint: while a device code is pending OpenIddict answers
// authorization_pending from its own pipeline, so ConnectController never sees these polls.
app.UseMiddleware<DevicePollingThrottle>();

app.UseAuthentication();
app.UseAuthorization();
app.MapControllers();
app.MapFallbackToFile("index.html");

app.Run();

// Exposed so WebApplicationFactory<Program> in the integration test project can host this app.
public partial class Program { }
