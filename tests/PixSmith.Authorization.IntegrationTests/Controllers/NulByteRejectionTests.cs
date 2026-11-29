using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using PixSmith.Authorization.DataContext;
using Xunit;

namespace PixSmith.Authorization.IntegrationTests.Controllers;

/// <summary>
/// CR-15: a NUL character (U+0000) in any input must be refused at the edge, not carried into
/// the database.
///
/// <para>
/// The finding was "malformed input causes server errors", and the 500 was real: Postgres
/// answers <c>22021: invalid byte sequence for encoding "UTF8": 0x00</c> for the parameter and
/// the <c>DbUpdateException</c> went unhandled. These tests run on SQLite, which does not raise
/// that error — it stores the embedded NUL instead. That makes them a weaker reproduction of
/// the crash and a stronger assertion of the fix: on this provider a request that reaches
/// persistence <em>succeeds</em>, so a passing test here can only mean the guard rejected the
/// input before the store ever saw it.
/// </para>
/// </summary>
public sealed class NulByteRejectionTests : IAsyncLifetime
{
    private SecurityWebApplicationFactory _factory = null!;

    public Task InitializeAsync()
    {
        _factory = new SecurityWebApplicationFactory();
        return Task.CompletedTask;
    }

    public Task DisposeAsync()
    {
        _factory.Dispose();
        return Task.CompletedTask;
    }

    private HttpClient Client() => _factory.CreateClient(
        new Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost/"),
            AllowAutoRedirect = false,
            HandleCookies = true,
        });

    // ─── Query string ────────────────────────────────────────────────────────

    [Fact]
    public async Task Authorize_with_a_nul_in_the_query_is_refused_in_the_oauth_error_shape()
    {
        var response = await Client().GetAsync(
            "/connect/authorize?client_id=blazor-client%00&response_type=code"
            + "&scope=openid&redirect_uri=https%3A%2F%2Flocalhost%2Fcb");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        // A conforming client reads `error` and nothing else, so the body has to be the OAuth
        // shape rather than ProblemDetails — and it must not be a redirect to redirect_uri,
        // which is itself one of the parameters that could be carrying the NUL.
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("invalid_request", body.RootElement.GetProperty("error").GetString());
        Assert.False(body.RootElement.TryGetProperty("title", out _));
    }

    [Fact]
    public async Task A_nul_in_the_query_of_a_non_protocol_path_is_refused_as_problem_details()
    {
        var response = await Client().GetAsync("/.well-known/openid-configuration?probe=%00");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(400, body.RootElement.GetProperty("status").GetInt32());
        Assert.False(body.RootElement.TryGetProperty("error", out _));
    }

    [Fact]
    public async Task A_nul_in_a_query_parameter_name_is_refused_too()
    {
        var response = await Client().GetAsync("/.well-known/openid-configuration?na%00me=x");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task The_same_request_without_the_nul_is_served_normally()
    {
        // The guard runs ahead of the router on every request, so proving it rejects is only
        // half of it: the ordinary path has to be untouched.
        var response = await Client().GetAsync("/.well-known/openid-configuration?probe=ok");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // ─── Request path ──────────────────────────────────────────────
    //
    // There is no test for a NUL in the path, because there is no way to send one through a
    // host: both Kestrel's and TestHost's URL decoders throw "The path contains null
    // characters" while parsing the request line, long before any middleware runs. Kestrel
    // answers that with its own 400. The guard checks Request.Path anyway — a later
    // UsePathBase or rewrite rule could set it from something other than the request line —
    // but that branch is unreachable today and a test asserting it would only be testing the
    // host. Verified by hand against the real server; see CLAUDE.md.

    // ─── Form bodies ─────────────────────────────────────────────────────────

    [Fact]
    public async Task Token_exchange_with_a_nul_in_the_form_is_refused_in_the_oauth_error_shape()
    {
        var response = await Client().PostAsync("/connect/token", new FormUrlEncodedContent(
        [
            new KeyValuePair<string, string>("grant_type", "client_credentials"),
            new("client_id", "m2m\0client"),
            new("client_secret", "irrelevant"),
        ]));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("invalid_request", body.RootElement.GetProperty("error").GetString());
    }

    [Fact]
    public async Task The_login_form_with_a_nul_is_refused_before_any_password_is_verified()
    {
        var client = Client();

        var page = await client.GetAsync("/Account/Login");
        var token = Regex.Match(
            await page.Content.ReadAsStringAsync(),
            "name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"").Groups[1].Value;

        var before = _factory.Services
            .GetRequiredService<PixSmith.Authorization.API.Security.DummyPasswordVerifier>()
            .Invocations;

        var response = await client.PostAsync("/Account/Login", new FormUrlEncodedContent(
        [
            new KeyValuePair<string, string>("Email", "victim\0@test.local"),
            new("Password", "whatever"),
            new("__RequestVerificationToken", token),
        ]));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        // Rejected ahead of the endpoint, so none of the login page's work ran — in particular
        // not the PBKDF2 verification that every other path through that page owes.
        Assert.Equal(before, _factory.Services
            .GetRequiredService<PixSmith.Authorization.API.Security.DummyPasswordVerifier>()
            .Invocations);
    }

    [Fact]
    public async Task A_multipart_field_with_a_nul_is_refused()
    {
        // The urlencoded reader refuses a NUL itself; the multipart one does not, so this is
        // the content type for which the guard's own field scan is the only thing looking.
        var body = new MultipartFormDataContent
        {
            { new StringContent("value\0tail"), "field" },
        };

        var response = await Client().PostAsync("/connect/token", body);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("invalid_request", json.RootElement.GetProperty("error").GetString());
        Assert.Contains("NUL", json.RootElement.GetProperty("error_description").GetString()!);
    }

    // ─── JSON bodies ─────────────────────────────────────────────────────────

    [Theory]
    [InlineData("username")]
    [InlineData("email")]
    [InlineData("firstName")]
    public async Task Registration_with_a_nul_in_a_json_string_is_a_400_and_writes_nothing(
        string field)
    {
        var payload = new Dictionary<string, string>
        {
            ["username"] = "nulprobe",
            ["email"] = "nulprobe@test.local",
            ["password"] = "CorrectHorseBattery12",
            ["confirmPassword"] = "CorrectHorseBattery12",
            ["firstName"] = "Nul",
            ["lastName"] = "Probe",
        };
        payload[field] += "\0tail";

        using var scope = _factory.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var profilesBefore = await db.UserProfiles.CountAsync();

        var response = await Client().PostAsync(
            "/api/account/register",
            new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);

        // Both halves of the user, because the two are written separately and the profile goes
        // first: a rejection that only stopped the Identity row would leave an orphan profile,
        // which nothing enumerates and nothing cleans up. UserProfile carries no name to match
        // on, so the count is the assertion.
        Assert.False(await db.Users.AnyAsync(u => u.UserName!.StartsWith("nulprobe")));
        Assert.Equal(profilesBefore, await db.UserProfiles.CountAsync());
    }

    [Fact]
    public async Task The_json_rejection_says_nothing_about_whether_the_address_exists()
    {
        // The registration endpoint answers identically for a taken and an untaken address on
        // purpose (CR-9). A new rejection path must not be the one that gives that away.
        var taken = await RegisterWithNulAsync(SecurityWebApplicationFactory.AdminEmail);
        var unknown = await RegisterWithNulAsync("nobody-at-all@test.local");

        Assert.Equal(taken.status, unknown.status);
        Assert.Equal(taken.body, unknown.body);
    }

    private async Task<(HttpStatusCode status, string body)> RegisterWithNulAsync(string email)
    {
        var response = await Client().PostAsync(
            "/api/account/register",
            new StringContent(
                JsonSerializer.Serialize(new Dictionary<string, string>
                {
                    ["username"] = "probe\0name",
                    ["email"] = email,
                    ["password"] = "CorrectHorseBattery12",
                    ["confirmPassword"] = "CorrectHorseBattery12",
                }),
                Encoding.UTF8,
                "application/json"));

        var body = await response.Content.ReadAsStringAsync();

        // The trace id differs per request and is not part of what the response discloses.
        return (response.StatusCode, Regex.Replace(body, "\"traceId\":\"[^\"]*\"", "\"traceId\":\"-\""));
    }

    // ─── The banner CR-16 removes from the proxy ─────────────────────────────

    [Fact]
    public async Task Kestrel_does_not_announce_itself()
    {
        // CR-16 is about nginx (staging/nginx.conf, server_tokens off), which this suite cannot
        // host. This is the same decision one layer in: the app's own Server header is gone, so
        // a deployment that exposes Kestrel directly does not name the stack either.
        var response = await Client().GetAsync("/.well-known/openid-configuration");

        Assert.False(response.Headers.Contains("Server"));
    }
}
