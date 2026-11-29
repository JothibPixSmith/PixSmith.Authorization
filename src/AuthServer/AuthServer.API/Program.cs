using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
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
