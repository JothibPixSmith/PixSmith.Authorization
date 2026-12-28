using System.Security.Cryptography.X509Certificates;
using OpenIddict.Server;

namespace PixSmith.Authorization.API.Security;

/// <summary>
/// Loads the X.509 certificates OpenIddict signs and encrypts tokens with.
///
/// <para>
/// Ephemeral keys are regenerated on every start, so each restart invalidates every token in
/// every integrated application and rotates the published JWKS out from under their
/// validators. That is tolerable for a single local instance and unacceptable anywhere real,
/// so outside development this configuration is <b>required</b> and startup fails without it.
/// </para>
///
/// <para>
/// Failing to start is the point. The alternative — quietly falling back to ephemeral keys —
/// produces a deployment that works in testing and then signs everybody out at the next
/// restart, which is far harder to diagnose than a refusal at boot.
/// </para>
///
/// <para>
/// <c>SigningRetiring</c> is the optional second signing certificate that makes a key rollover
/// possible without a maintenance window: it is published in the JWKS alongside the current
/// one, so tokens signed by the outgoing key keep validating in applications that select a key
/// by <c>kid</c>, while new tokens are signed by whichever key OpenIddict prefers. Withdraw it
/// once every token it signed has expired.
/// </para>
/// </summary>
public static class OpenIddictCertificates
{
    public const string SectionName = "OpenIddict:Certificates";

    public static void Configure(
        OpenIddictServerBuilder options, IConfiguration configuration, IHostEnvironment environment)
    {
        var section = configuration.GetSection(SectionName);

        var signing = Load(section.GetSection("Signing"), "signing");
        var encryption = Load(section.GetSection("Encryption"), "encryption");
        var retiring = Load(section.GetSection("SigningRetiring"), "retiring signing");

        if (retiring is not null && signing is null)
        {
            throw new InvalidOperationException(
                $"{SectionName}:SigningRetiring is configured but {SectionName}:Signing is not. " +
                "The retiring certificate is published alongside the current one; on its own it " +
                "would be the current one, which is not what withdrawing a key means.");
        }

        if (signing is not null && encryption is not null)
        {
            options.AddSigningCertificate(signing)
                   .AddEncryptionCertificate(encryption);

            if (retiring is not null)
            {
                // Registered second, which decides nothing. OpenIddict sorts
                // OpenIddictServerOptions.SigningCredentials in its own PostConfigure and signs
                // with SigningCredentials.First(), so the order these are added in is discarded
                // before it is ever read. Among valid X.509 keys the comparer prefers "the one
                // with the furthest expiration date" — so the certificate that signs is the one
                // that expires LAST, not the one that was issued last and not the one named
                // Signing. A replacement generated with a nearer NotAfter than the key it
                // replaces leaves the outgoing key signing, silently; the startup log below is
                // what shows which way round it actually came out, and
                // OpenIddictSigningKeyOrderTests pins the rule so an upgrade that changes it
                // fails loudly rather than quietly re-pointing production at a retired key.
                options.AddSigningCertificate(retiring);
            }

            return;
        }

        if (signing is not null || encryption is not null)
        {
            throw new InvalidOperationException(
                $"Only one of {SectionName}:Signing and {SectionName}:Encryption is configured. " +
                "Configure both or neither — a half-configured pair would silently fall back to " +
                "ephemeral keys for the other half.");
        }

        // Development and Testing may run without certificates. Everything else may not.
        if (environment.IsDevelopment() || environment.IsEnvironment("Testing"))
        {
            if (environment.IsDevelopment())
            {
                options.AddDevelopmentEncryptionCertificate()
                       .AddDevelopmentSigningCertificate();
            }
            else
            {
                options.AddEphemeralEncryptionKey()
                       .AddEphemeralSigningKey();
            }

            return;
        }

        throw new InvalidOperationException(
            $"""
            No token certificates are configured and the environment is '{environment.EnvironmentName}'.

            Ephemeral keys would invalidate every issued token on each restart and rotate the
            JWKS out from under every integrated application, so startup is refused instead.

            Configure both, as a file path or base64-encoded PKCS#12:

              {SectionName}:Signing:Path        /run/secrets/signing.pfx
              {SectionName}:Signing:Password    <password>
              {SectionName}:Encryption:Path     /run/secrets/encryption.pfx
              {SectionName}:Encryption:Password <password>

            or {SectionName}:Signing:Base64 / :Encryption:Base64 for secret stores that only
            carry strings.

            {SectionName}:SigningRetiring:Path / :Base64 / :Password is optional, and takes a
            second signing certificate that is published in the JWKS but kept for verification
            only, so a key can be rolled over without invalidating tokens already issued.

            Generate a pair with:

              openssl req -x509 -newkey rsa:3072 -keyout k.pem -out c.pem -days 3650 -nodes \
                -subj "/CN=PixSmith Authorization Signing"
              openssl pkcs12 -export -inkey k.pem -in c.pem -out signing.pfx -passout pass:<password>

            3072 bits, not 2048: this key's public half is published at /.well-known/jwks and
            anything able to forge a signature can mint a token for any user, with any claim,
            for as long as the key lives — and -days 3650 is a decade. 2048 is the floor that
            recommendations are moving off, not a margin.

            Use separate certificates for signing and encryption, and keep them across
            deployments — replacing them has the same effect as an ephemeral key.
            """);
    }

    private static X509Certificate2? Load(IConfigurationSection section, string purpose)
    {
        var path = section["Path"];
        var base64 = section["Base64"];
        var password = section["Password"];

        if (string.IsNullOrWhiteSpace(path) && string.IsNullOrWhiteSpace(base64))
            return null;

        if (!string.IsNullOrWhiteSpace(path) && !string.IsNullOrWhiteSpace(base64))
        {
            throw new InvalidOperationException(
                $"The {purpose} certificate specifies both Path and Base64. Use one.");
        }

        try
        {
            // EphemeralKeySet keeps the private key out of the filesystem, which matters in a
            // container whose key store is not persisted and may not be writable at all.
            const X509KeyStorageFlags flags = X509KeyStorageFlags.EphemeralKeySet;

            var certificate = !string.IsNullOrWhiteSpace(path)
                ? X509CertificateLoader.LoadPkcs12FromFile(path, password, flags)
                : X509CertificateLoader.LoadPkcs12(Convert.FromBase64String(base64!), password, flags);

            if (!certificate.HasPrivateKey)
            {
                throw new InvalidOperationException(
                    $"The {purpose} certificate has no private key. Export it as PKCS#12 including " +
                    "the key, not as a bare public certificate.");
            }

            return certificate;
        }
        catch (Exception ex) when (ex is not InvalidOperationException)
        {
            throw new InvalidOperationException(
                $"The {purpose} certificate could not be loaded: {ex.Message}", ex);
        }
    }
}
