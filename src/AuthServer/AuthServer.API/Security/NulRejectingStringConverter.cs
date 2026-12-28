using System.Text.Json;
using System.Text.Json.Serialization;

namespace PixSmith.Authorization.API.Security;

/// <summary>
/// Refuses a NUL character (U+0000) in any string deserialized from a JSON request body.
/// <para>
/// <see cref="NulByteGuard"/> covers the path, query string and form; this covers the other
/// way a value reaches the server. Every <c>/api</c> endpoint takes its input as
/// <c>[FromBody]</c> JSON, and <c>"\u0000"</c> is a perfectly well-formed JSON escape, so
/// nothing before model binding sees anything wrong with it: <c>POST /api/account/register</c>
/// with a NUL in <c>username</c> or <c>firstName</c> returned 500 from Postgres.
/// </para>
/// <para>
/// Doing it in the converter rather than in a validation attribute is what makes it exhaustive.
/// It applies to every string on every request DTO, including the ones nested in lists and
/// dictionaries, and to any DTO added later — none of which has to remember to ask. Throwing
/// <see cref="JsonException"/> is how the input formatter is told: MVC turns it into a 400 with
/// the message in model state, which is the same answer any other malformed body gets.
/// </para>
/// </summary>
public sealed class NulRejectingStringConverter : JsonConverter<string>
{
    internal const string Message =
        "A string value contained a NUL character, which is not accepted.";

    public override string? Read(
        ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        reader.TokenType == JsonTokenType.Null ? null : Check(reader.GetString());

    /// <summary>
    /// Dictionary keys take a separate path through the reader. Without this override a
    /// <c>Dictionary&lt;string, …&gt;</c> property — of which the tenant member and
    /// application-role shapes have several — would throw <see cref="NotSupportedException"/>
    /// the moment this converter was registered, turning a hardening change into an outage.
    /// </summary>
    public override string ReadAsPropertyName(
        ref Utf8JsonReader reader, Type typeToConvert, JsonSerializerOptions options) =>
        Check(reader.GetString())!;

    // Responses are this server's own output, so there is nothing to validate on the way out;
    // both writers exist only so registering the converter does not break serialization.
    public override void Write(
        Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value);

    public override void WriteAsPropertyName(
        Utf8JsonWriter writer, string value, JsonSerializerOptions options) =>
        writer.WritePropertyName(value);

    private static string? Check(string? value) =>
        value is not null && value.Contains('\0', StringComparison.Ordinal)
            ? throw new JsonException(Message)
            : value;
}
