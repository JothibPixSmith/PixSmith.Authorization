using System.Text.Json;

namespace PixSmith.Authorization.API.Security;

/// <summary>
/// Refuses any request carrying a NUL character (U+0000) in its path, query string or form,
/// before anything tries to read or store it.
/// <para>
/// A NUL is not a value any of this server's inputs can legitimately contain, and everything
/// downstream disagrees about what to do with one. Postgres rejects the parameter outright —
/// <c>22021: invalid byte sequence for encoding "UTF8": 0x00</c> — which surfaced as an
/// unhandled <c>DbUpdateException</c> and a 500 from <c>/connect/authorize</c> and
/// <c>/api/account/register</c>. SQLite, the default provider, does the quieter and worse
/// thing: it stores the embedded NUL, so a username or email can be written that no later
/// comparison will match the way its owner expects.
/// </para>
/// <para>
/// A form body took a different route to the same 500. ASP.NET Core's own urlencoded reader
/// refuses a NUL — <c>InvalidDataException("The form value contains invalid characters.")</c> —
/// but it throws it wherever the form is first read, which for <c>/connect/token</c> is inside
/// OpenIddict's pipeline, where nothing catches it. So this guard reads the form itself and
/// answers for it; see <see cref="FindFaultAsync"/>.
/// </para>
/// <para>
/// The 500 is itself the finding. It says the input got past everything that was supposed to
/// look at it, it returns a stack trace in Development, and on the registration endpoint it
/// breaks the byte-identical response that stops that endpoint enumerating accounts. Rejecting
/// at the edge makes the answer uniform and cheap: no database round trip, no password hashing,
/// no exception. JSON request bodies are covered separately, by
/// <see cref="NulRejectingStringConverter"/> — model binding gets there first, so for those the
/// check belongs in the deserializer rather than here.
/// </para>
/// </summary>
public static class NulByteGuard
{
    /// <summary>
    /// Protocol endpoints answer in the OAuth error shape (RFC 6749 §5.2) rather than
    /// ProblemDetails, because a conforming client parses <c>error</c> and nothing else. Note
    /// that this is returned directly and never redirected to <c>redirect_uri</c>, even from
    /// the authorization endpoint: the request is malformed, and the redirect URI is one of the
    /// parameters that may be carrying the NUL.
    /// </summary>
    private const string ConnectPrefix = "/connect";

    // Spelled without "U+0000" on purpose: System.Text.Json's default encoder escapes
    // the plus, so the wire body read "U\\u002B0000" — correct JSON, and unreadable to
    // anyone looking at a raw response.
    private const string NulDetail =
        "A value contained a NUL character, which is not accepted.";

    private const string UnreadableFormDetail =
        "The request body could not be read as a form.";

    /// <summary>Where the fault was, and what to tell the caller about it.</summary>
    private readonly record struct Fault(string Where, string Detail);

    public static IApplicationBuilder UseNulByteGuard(this IApplicationBuilder app) =>
        app.Use(async (context, next) =>
        {
            var fault = await FindFaultAsync(context.Request);

            if (fault is null)
            {
                await next();
                return;
            }

            // The offending value is deliberately not logged: it is attacker-controlled, it
            // would carry the NUL into the log sink, and the location is the diagnostic part.
            context.RequestServices
                .GetRequiredService<ILoggerFactory>()
                .CreateLogger(typeof(NulByteGuard).FullName!)
                .LogWarning(
                    "Rejected a malformed request ({Where}) for {Method} {Path}.",
                    fault.Value.Where, context.Request.Method, context.Request.Path);

            await WriteRejectionAsync(context, fault.Value.Detail);
        });

    private static async Task<Fault?> FindFaultAsync(HttpRequest request)
    {
        // Belt and braces. Kestrel's URL decoder refuses a NUL while parsing the request
        // line — "The path contains null characters" — and answers 400 itself, so a %00 in
        // the path never reaches this check. It stays because Request.Path is not required to
        // have come from the request line: UsePathBase, a rewrite rule or any middleware above
        // this one can set it, and then this is the only thing looking.
        if (Contains(request.Path.Value))
        {
            return new Fault("a NUL in the request path", NulDetail);
        }

        // Keys as well as values. A key is just as capable of reaching a store, and a caller
        // that puts a NUL in one is not making a request worth servicing either way.
        foreach (var (key, values) in request.Query)
        {
            if (Contains(key))
            {
                return new Fault("a NUL in a query string parameter name", NulDetail);
            }

            foreach (var value in values)
            {
                if (Contains(value))
                {
                    return new Fault(
                        $"a NUL in the query string parameter '{Sanitize(key)}'", NulDetail);
                }
            }
        }

        if (!request.HasFormContentType)
        {
            return null;
        }

        IFormCollection form;
        try
        {
            // ReadFormAsync, not the Form property: that getter is sync-over-async and throws
            // under Kestrel's default AllowSynchronousIO=false. The result is cached on the
            // request's form feature, so MVC and OpenIddict read this parse rather than doing
            // their own — the body is read once either way.
            form = await request.ReadFormAsync(request.HttpContext.RequestAborted);
        }
        catch (InvalidDataException)
        {
            // What the framework throws for a body it cannot parse, including — the reason this
            // catch exists — a urlencoded value containing a NUL. Reading the form here is what
            // moves that exception somewhere it can be answered: left to OpenIddict or to MVC's
            // model binding it is unhandled, and an unhandled exception is a 500.
            //
            // Deliberately not narrowed to the NUL case by matching on the message. Every body
            // this reader rejects is a client error, every one of them was a 500, and a 400 is
            // the right answer to all of them.
            return new Fault("an unparseable form body", UnreadableFormDetail);
        }

        // Only reachable for multipart bodies: the urlencoded reader above refuses a NUL before
        // returning, so for that content type this loop finds nothing. Multipart gets no such
        // check from the framework, and MVC binds its fields to action parameters just the same.
        foreach (var (key, values) in form)
        {
            if (Contains(key))
            {
                return new Fault("a NUL in a form field name", NulDetail);
            }

            foreach (var value in values)
            {
                if (Contains(value))
                {
                    return new Fault($"a NUL in the form field '{Sanitize(key)}'", NulDetail);
                }
            }
        }

        return null;
    }

    private static bool Contains(string? value) =>
        value is not null && value.Contains('\0', StringComparison.Ordinal);

    /// <summary>
    /// A parameter name is echoed into the log, so strip anything that could forge a log line
    /// or carry a control character along with it, and cap the length.
    /// </summary>
    private static string Sanitize(string key) =>
        new([.. key.Where(c => !char.IsControl(c)).Take(64)]);

    private static async Task WriteRejectionAsync(HttpContext context, string detail)
    {
        var response = context.Response;
        response.StatusCode = StatusCodes.Status400BadRequest;
        response.Headers.CacheControl = "no-store";

        if (context.Request.Path.StartsWithSegments(
                ConnectPrefix, StringComparison.OrdinalIgnoreCase))
        {
            response.ContentType = "application/json; charset=utf-8";
            await response.WriteAsync(JsonSerializer.Serialize(new
            {
                error = "invalid_request",
                error_description = detail,
            }));
            return;
        }

        response.ContentType = "application/problem+json; charset=utf-8";
        await response.WriteAsync(JsonSerializer.Serialize(new
        {
            title = "Bad Request",
            status = StatusCodes.Status400BadRequest,
            detail,
        }));
    }
}
