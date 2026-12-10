using System.Text.Json;
using OpenIddict.Abstractions;
using PixSmith.Authorization.Infrastructure.OpenIddict;
using Xunit;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace PixSmith.Authorization.UnitTests.Services;

/// <summary>
/// CR-23 / ASVS 5.0 10.4.12: the per-client <c>response_mode</c> allowlist.
/// </summary>
public sealed class ResponseModePolicyTests
{
    // ── The effective mode ────────────────────────────────────────────────────

    /// <summary>
    /// The load-bearing case. <c>response_mode</c> is optional and the default follows the
    /// response type, so an allowlist that compared the raw parameter would let every request
    /// omitting it through unchecked — which is most of them, the Blazor client and the whole
    /// integration suite included.
    /// </summary>
    [Theory]
    [InlineData(null, "code", ResponseModes.Query)]
    [InlineData("", "code", ResponseModes.Query)]
    [InlineData(null, "token", ResponseModes.Fragment)]
    [InlineData(null, "id_token", ResponseModes.Fragment)]
    [InlineData(null, "code id_token", ResponseModes.Fragment)]
    [InlineData(null, null, ResponseModes.Query)]
    // An explicit mode is taken as written, whatever the response type implies.
    [InlineData("form_post", "code", ResponseModes.FormPost)]
    [InlineData("  query  ", "token", ResponseModes.Query)]
    public void EffectiveMode_defaults_from_the_response_type(
        string? mode, string? type, string expected) =>
        Assert.Equal(expected, ResponseModePolicy.EffectiveMode(mode, type));

    // ── The comparison ────────────────────────────────────────────────────────

    [Fact]
    public void IsAllowed_matches_case_insensitively()
    {
        Assert.True(ResponseModePolicy.IsAllowed([ResponseModes.Query], "QUERY"));
        Assert.False(ResponseModePolicy.IsAllowed([ResponseModes.Query], ResponseModes.FormPost));
        Assert.True(ResponseModePolicy.IsAllowed(
            [ResponseModes.Query, ResponseModes.FormPost], ResponseModes.FormPost));
    }

    /// <summary>
    /// No allowlist stored means unrestricted, not "nothing allowed". Narrowing every
    /// application already in a database to <c>query</c> on first deployment would break any
    /// client using another mode, with an error that says nothing about why — so the seeder
    /// and the admin API set the property instead, and the seeder names whatever is left.
    /// </summary>
    [Fact]
    public void A_missing_allowlist_restricts_nothing()
    {
        Assert.Null(ResponseModePolicy.Read(new Dictionary<string, JsonElement>()));
        Assert.Null(ResponseModePolicy.Read((IReadOnlyDictionary<string, JsonElement>?)null));
        Assert.True(ResponseModePolicy.IsAllowed(null, ResponseModes.Fragment));
    }

    // ── Storage round trip ────────────────────────────────────────────────────

    [Fact]
    public void Apply_and_Read_round_trip_through_the_descriptor()
    {
        var descriptor = new OpenIddictApplicationDescriptor();
        ResponseModePolicy.Apply(descriptor, [ResponseModes.Query, ResponseModes.FormPost]);

        Assert.Equal(
            [ResponseModes.Query, ResponseModes.FormPost],
            ResponseModePolicy.Read(descriptor.Properties)!);
    }

    [Fact]
    public void Apply_replaces_rather_than_merges()
    {
        var descriptor = new OpenIddictApplicationDescriptor();
        ResponseModePolicy.Apply(descriptor, [ResponseModes.FormPost]);
        ResponseModePolicy.Apply(descriptor, [ResponseModes.Query]);

        Assert.Equal([ResponseModes.Query], ResponseModePolicy.Read(descriptor.Properties)!);
    }

    /// <summary>
    /// A corrupt stored value is read as "no allowlist" rather than "nothing allowed": this
    /// property is a restriction, and a restriction nobody can parse must not become a denial
    /// of service against the client it was meant to protect.
    /// </summary>
    [Theory]
    [InlineData("\"query\"")]
    [InlineData("17")]
    [InlineData("{}")]
    [InlineData("[]")]
    [InlineData("[1, 2]")]
    public void A_malformed_allowlist_restricts_nothing(string json)
    {
        var properties = new Dictionary<string, JsonElement>
        {
            [ResponseModePolicy.PropertyName] = JsonDocument.Parse(json).RootElement,
        };

        Assert.Null(ResponseModePolicy.Read(properties));
    }

    // ── Normalization ─────────────────────────────────────────────────────────

    [Fact]
    public void TryNormalize_reads_omission_as_query()
    {
        Assert.True(ResponseModePolicy.TryNormalize(null, out var normalized, out _));
        Assert.Equal([ResponseModes.Query], normalized);

        Assert.True(ResponseModePolicy.TryNormalize([], out normalized, out _));
        Assert.Equal([ResponseModes.Query], normalized);

        // Whitespace-only entries are not a request for anything either.
        Assert.True(ResponseModePolicy.TryNormalize(["  "], out normalized, out _));
        Assert.Equal([ResponseModes.Query], normalized);
    }

    [Fact]
    public void TryNormalize_is_case_insensitive_and_drops_duplicates()
    {
        Assert.True(ResponseModePolicy.TryNormalize(
            ["QUERY", "query", " Form_Post "], out var normalized, out _));

        Assert.Equal([ResponseModes.Query, ResponseModes.FormPost], normalized);
    }

    /// <summary>
    /// JARM's signed-response modes are refused rather than dropped: nothing here signs
    /// response parameters, so accepting <c>query.jwt</c> would register a mode the server
    /// cannot honour and the client would discover it at its first authorization request.
    /// </summary>
    [Theory]
    [InlineData("query.jwt")]
    [InlineData("form_post.jwt")]
    [InlineData("web_message")]
    [InlineData("fragmnet")]
    public void TryNormalize_refuses_a_mode_the_server_cannot_grant(string mode)
    {
        Assert.False(ResponseModePolicy.TryNormalize([mode], out _, out var error));
        Assert.NotNull(error);
        Assert.Contains(mode, error);
        foreach (var supported in ResponseModePolicy.Supported)
            Assert.Contains(supported, error);
    }

    /// <summary>One bad value refuses the whole list rather than silently keeping the rest.</summary>
    [Fact]
    public void TryNormalize_refuses_the_list_not_just_the_bad_entry()
    {
        Assert.False(ResponseModePolicy.TryNormalize(
            [ResponseModes.Query, "query.jwt"], out _, out var error));
        Assert.NotNull(error);
    }
}
