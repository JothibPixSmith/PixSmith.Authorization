using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace PixSmith.Authorization.Services;

/// <summary>
/// The canonical string that provisioning signatures are computed over.
///
/// <para>
/// Shared by the server and by operator tooling so there is exactly one definition of what
/// gets signed. Every field that determines the effect of the request is covered: change the
/// tenant name, the target tenant id, or the HTTP verb and the signatures no longer verify.
/// A signature is therefore an authorization of <i>one specific action</i>, not a bearer
/// credential that can be pointed at anything.
/// </para>
/// </summary>
public static class ProvisioningSignature
{
    /// <summary>Bumping this invalidates every previously produced signature by design.</summary>
    public const string Version = "PIXSMITH-TENANT-PROVISION-v1";

    public const string NonceHeader     = "X-Provision-Nonce";
    public const string TimestampHeader = "X-Provision-Timestamp";
    public const string SignatureHeader = "X-Provision-Signature";

    /// <summary>
    /// Builds the canonical payload.
    ///
    /// <para>
    /// Fields are newline-separated; none of them may contain a newline (the nonce charset is
    /// validated, the timestamp is numeric, the body is reduced to a hex digest), so the
    /// encoding is unambiguous and cannot be confused by a crafted value that splices in
    /// extra fields.
    /// </para>
    ///
    /// <para>
    /// The body digest stays SHA-256 even for a P-384 signer, and it has to: every signer on a
    /// request signs the <i>same</i> canonical string, so this digest cannot depend on whose
    /// key is signing without making a mixed-curve quorum impossible. Moving it to SHA-384
    /// means bumping <see cref="Version"/>, which invalidates every signature and every copy
    /// of the signing script at once — worth doing when no P-256 key is left, not during the
    /// migration. SHA-256 collision resistance (128 bits) is not the weak link here either
    /// way; it is a strength mismatch, not an exposure.
    /// </para>
    /// </summary>
    public static string BuildPayload(
        string method, string path, string nonce, long unixTimestamp, ReadOnlySpan<byte> body)
    {
        var sb = new StringBuilder();
        sb.Append(Version).Append('\n');
        sb.Append(method.ToUpperInvariant()).Append('\n');
        sb.Append(path).Append('\n');
        sb.Append(nonce).Append('\n');
        sb.Append(unixTimestamp.ToString(CultureInfo.InvariantCulture)).Append('\n');
        sb.Append(Convert.ToHexString(SHA256.HashData(body)).ToLowerInvariant());
        return sb.ToString();
    }

    /// <summary>
    /// Nonces are restricted to URL-safe base64 / hex characters so they cannot inject a
    /// newline into the canonical payload. 16 characters is the floor for unguessability.
    /// </summary>
    public static bool IsWellFormedNonce(string? nonce) =>
        !string.IsNullOrEmpty(nonce)
        && nonce.Length is >= 16 and <= 128
        && nonce.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    /// <summary>
    /// The curves an operator key may be on, each paired with the digest its signatures must
    /// use. Keyed by curve <b>OID</b> rather than by key size or friendly name, and both of
    /// those were deliberate.
    ///
    /// <para>
    /// A size check — what this used to be, <c>KeySize != 256</c> — is not a curve check:
    /// <c>secp256k1</c> and the 256-bit Brainpool curves are all 256 bits and all passed it.
    /// That was tolerable while P-256 was the only curve anyone was asked to generate, and
    /// stopped being tolerable the moment a second curve was allowed, because "256 bits" is
    /// now the property under suspicion rather than the property being required.
    /// </para>
    ///
    /// <para>
    /// The friendly name is not stable across platforms: .NET 10 on this machine reports
    /// <c>ECDSA_P256</c> where other runtimes report <c>nistP256</c> or <c>prime256v1</c> for
    /// the same key. <c>Oid.Value</c> is the same string everywhere, and is populated for a
    /// named curve whether the key arrived as PEM or as bare SPKI (measured both ways).
    /// </para>
    ///
    /// <para>
    /// The digest is bound to the curve so that a key cannot be upgraded while its signatures
    /// stay at the old strength — a P-384 key signing SHA-256 digests is a 192-bit key doing
    /// 128-bit work, which looks like a completed migration and is not one.
    /// </para>
    /// </summary>
    private static readonly Dictionary<string, HashAlgorithmName> AcceptedCurves = new()
    {
        ["1.2.840.10045.3.1.7"] = HashAlgorithmName.SHA256,   // NIST P-256 (secp256r1, prime256v1)
        ["1.3.132.0.34"]        = HashAlgorithmName.SHA384,   // NIST P-384 (secp384r1)
    };

    /// <summary>
    /// Which curve an enrolled public key is on: <c>P-256</c>, <c>P-384</c>, or null when the
    /// key cannot be parsed or is on a curve this server will not accept.
    ///
    /// <para>
    /// Exists for the startup log. A key that fails here never counts toward the quorum, and
    /// since provisioning fails closed that shows up as "the request was refused" — which is
    /// indistinguishable from a wrong signature, and sends whoever is debugging it looking at
    /// the signing script rather than at the enrolled key.
    /// </para>
    /// </summary>
    public static string? CurveOf(string publicKey)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ImportPublicKey(ecdsa, publicKey);

            var oid = ecdsa.ExportParameters(false).Curve.Oid.Value;

            return oid switch
            {
                "1.2.840.10045.3.1.7" => "P-256",
                "1.3.132.0.34"        => "P-384",
                _                     => null,
            };
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or FormatException)
        {
            return null;
        }
    }

    /// <summary>
    /// Verifies one ECDSA signature: P-256 with SHA-256, or P-384 with SHA-384.
    ///
    /// <para>
    /// Accepts both DER (what <c>openssl dgst -sign</c> emits) and IEEE P1363 fixed-width
    /// r||s (what .NET emits by default), so operators are not forced onto bespoke tooling
    /// to sign a request.
    /// </para>
    ///
    /// <para>
    /// Both curves are accepted at once on purpose: the quorum is drawn from distinct enrolled
    /// keys, so a migration to P-384 is a key-by-key replacement with mixed curves in force
    /// while it runs. Refusing P-256 the moment P-384 arrived would have locked every existing
    /// holder out of a control that fails closed — an outage in the one operation that cannot
    /// be performed any other way.
    /// </para>
    /// </summary>
    public static bool Verify(string publicKey, string payload, byte[] signature)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ImportPublicKey(ecdsa, publicKey);

            var oid = ecdsa.ExportParameters(false).Curve.Oid.Value;

            // An explicit-parameters key has no OID at all, and is refused along with every
            // curve that is not on the list.
            if (oid is null || !AcceptedCurves.TryGetValue(oid, out var digest))
                return false;

            var data = Encoding.UTF8.GetBytes(payload);

            return ecdsa.VerifyData(data, signature, digest,
                       DSASignatureFormat.Rfc3279DerSequence)
                || ecdsa.VerifyData(data, signature, digest,
                       DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            // Malformed key or signature is a verification failure, never an error the
            // caller can distinguish from a wrong signature.
            return false;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (FormatException)
        {
            // Base64 that is not base64: a malformed enrolled key, same as the above.
            return false;
        }
    }

    private static void ImportPublicKey(ECDsa ecdsa, string publicKey)
    {
        var trimmed = publicKey.Trim();

        if (trimmed.StartsWith("-----BEGIN", StringComparison.Ordinal))
            ecdsa.ImportFromPem(trimmed);
        else
            ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(trimmed), out _);
    }
}
