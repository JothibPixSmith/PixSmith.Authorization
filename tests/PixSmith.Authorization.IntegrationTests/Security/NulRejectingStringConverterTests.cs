using System.Text.Json;
using PixSmith.Authorization.API.Security;
using PixSmith.Authorization.DataContext;
using Xunit;

namespace PixSmith.Authorization.IntegrationTests.Security;

/// <summary>
/// CR-15, the JSON half: a NUL character in a request body must be refused by the
/// deserializer. These sit beside the endpoint tests in
/// <see cref="Controllers.NulByteRejectionTests"/>, which prove the converter is actually
/// registered; these prove it covers the shapes an endpoint test cannot reach cheaply —
/// nested lists, and the dictionary keys that would have thrown
/// <see cref="NotSupportedException"/> had the property-name overrides been left out.
/// <para>
/// They live in the integration project rather than the unit one only because the converter
/// is in the API project, which the unit project does not reference.
/// </para>
/// </summary>
public sealed class NulRejectingStringConverterTests
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new NulRejectingStringConverter() },
    };

    [Fact]
    public void An_ordinary_string_is_unaffected()
    {
        var request = JsonSerializer.Deserialize<CreateTenantRequest>(
            """{"name":"Acme Corp","description":"nothing unusual"}""", Options);

        Assert.Equal("Acme Corp", request!.Name);
        Assert.Equal("nothing unusual", request.Description);
    }

    [Fact]
    public void A_null_stays_null_rather_than_being_rejected()
    {
        // The converter sees the null token too, so a nullable property has to survive it.
        var request = JsonSerializer.Deserialize<CreateTenantRequest>(
            """{"name":"Acme Corp","description":null}""", Options);

        Assert.Null(request!.Description);
    }

    [Theory]
    [InlineData(@"{""name"":""Acme\u0000Corp"",""description"":null}")]
    [InlineData(@"{""name"":""Acme Corp"",""description"":""\u0000""}")]
    public void A_nul_anywhere_in_a_string_is_refused(string json)
    {
        var error = Assert.Throws<JsonException>(
            () => JsonSerializer.Deserialize<CreateTenantRequest>(json, Options));

        Assert.Contains("NUL", error.Message);
    }

    [Fact]
    public void A_nul_inside_a_list_element_is_refused()
    {
        var json = """
            {"clientId":"app","clientType":"public","redirectUris":["https://ok/cb","https://b\u0000d/cb"],
             "postLogoutRedirectUris":[],"scopes":[],"grantTypes":[]}
            """;

        Assert.Throws<JsonException>(
            () => JsonSerializer.Deserialize<CreateOidcAppRequest>(json, Options));
    }

    [Fact]
    public void A_dictionary_keyed_by_string_still_round_trips()
    {
        // The regression this guards: a JsonConverter<string> without ReadAsPropertyName makes
        // every Dictionary<string, …> property throw NotSupportedException the moment it is
        // registered. UpdateTenantMemberRequest has one, so this is a live shape.
        var json = """
            {"isActive":true,"roles":["Member"],"applicationRoles":{"blazor-client":["Viewer"]}}
            """;

        var request = JsonSerializer.Deserialize<UpdateTenantMemberRequest>(json, Options);

        Assert.Equal(["Viewer"], request!.ApplicationRoles["blazor-client"]);

        // And the same converter must not break the way out.
        Assert.Contains(
            "blazor-client", JsonSerializer.Serialize(request, Options));
    }

    [Fact]
    public void A_nul_in_a_dictionary_key_is_refused()
    {
        var json = """
            {"isActive":true,"roles":[],"applicationRoles":{"blazor\u0000client":["Viewer"]}}
            """;

        Assert.Throws<JsonException>(
            () => JsonSerializer.Deserialize<UpdateTenantMemberRequest>(json, Options));
    }
}
