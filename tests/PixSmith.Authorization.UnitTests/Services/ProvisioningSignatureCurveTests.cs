using System.Security.Cryptography;
using System.Text;
using PixSmith.Authorization.Services;
using Xunit;

namespace PixSmith.Authorization.UnitTests.Services;

/// <summary>
/// Which keys may authorize a tenancy, and with which digest.
///
/// <para>
/// The check used to be <c>KeySize != 256</c>, which is a size check wearing a curve check's
/// clothes: it mandated P-256 as long as nobody brought a different 256-bit curve, and it
/// refused P-384 outright. These tests pin the replacement — an explicit curve allowlist with
/// the digest bound to the curve — and they pin it from both sides, because each half fails
/// silently on its own. A curve nobody intended still verifies if only the size is checked,
/// and a key "upgraded" to P-384 while its signatures stay on SHA-256 is a migration that
/// reports success without delivering anything.
/// </para>
/// </summary>
public sealed class ProvisioningSignatureCurveTests
{
    private const string Payload = "PIXSMITH-TENANT-PROVISION-v1\nPOST\n/api/admin/tenants\nnonce\n1\nbeef";

    private static string Spki(ECDsa key) => Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());

    private static byte[] Sign(
        ECDsa key, HashAlgorithmName digest,
        DSASignatureFormat format = DSASignatureFormat.Rfc3279DerSequence,
        string payload = Payload) =>
        key.SignData(Encoding.UTF8.GetBytes(payload), digest, format);

    // ── The two accepted curves, each with its own digest ────────────────────

    [Theory]
    [InlineData(DSASignatureFormat.Rfc3279DerSequence)]          // openssl dgst -sign
    [InlineData(DSASignatureFormat.IeeeP1363FixedFieldConcatenation)]  // .NET's default
    public void A_P256_key_signing_SHA256_verifies(DSASignatureFormat format)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Assert.True(ProvisioningSignature.Verify(
            Spki(key), Payload, Sign(key, HashAlgorithmName.SHA256, format)));
    }

    [Theory]
    [InlineData(DSASignatureFormat.Rfc3279DerSequence)]
    [InlineData(DSASignatureFormat.IeeeP1363FixedFieldConcatenation)]
    public void A_P384_key_signing_SHA384_verifies(DSASignatureFormat format)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);

        Assert.True(ProvisioningSignature.Verify(
            Spki(key), Payload, Sign(key, HashAlgorithmName.SHA384, format)));
    }

    /// <summary>
    /// P-256 is still accepted, and that is the point of accepting two curves at once: the
    /// quorum is drawn from distinct keys, so holders migrate one at a time. Refusing P-256
    /// when P-384 arrived would have locked every existing holder out of a control that fails
    /// closed — and tenancy creation has no other path.
    /// </summary>
    [Fact]
    public void Both_curves_are_usable_at_the_same_time()
    {
        using var legacy = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var upgraded = ECDsa.Create(ECCurve.NamedCurves.nistP384);

        Assert.True(ProvisioningSignature.Verify(
            Spki(legacy), Payload, Sign(legacy, HashAlgorithmName.SHA256)));
        Assert.True(ProvisioningSignature.Verify(
            Spki(upgraded), Payload, Sign(upgraded, HashAlgorithmName.SHA384)));
    }

    // ── The digest is bound to the curve ─────────────────────────────────────

    /// <summary>
    /// A 192-bit key doing 128-bit work. The signature is cryptographically valid and is
    /// refused anyway, because accepting it would mean a holder could reissue on P-384, keep
    /// signing exactly as before, and see every request succeed — which is indistinguishable
    /// from a finished migration and is not one.
    /// </summary>
    [Fact]
    public void A_P384_key_signing_SHA256_is_refused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);

        Assert.False(ProvisioningSignature.Verify(
            Spki(key), Payload, Sign(key, HashAlgorithmName.SHA256)));
    }

    [Fact]
    public void A_P256_key_signing_SHA384_is_refused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        Assert.False(ProvisioningSignature.Verify(
            Spki(key), Payload, Sign(key, HashAlgorithmName.SHA384)));
    }

    // ── Curves that are not on the list ──────────────────────────────────────

    /// <summary>
    /// 256 bits, and not P-256. This is exactly what the old size check let through: the
    /// server believed it required P-256 and would have accepted a Bitcoin-style key, on a
    /// curve nobody reviewed, as an authorization to create a tenancy.
    /// </summary>
    [Fact]
    public void A_different_256_bit_curve_is_refused()
    {
        using var key = ECDsa.Create(ECCurve.CreateFromFriendlyName("secp256k1"));

        Assert.Equal(256, key.KeySize);   // would have passed `KeySize != 256`
        Assert.Null(ProvisioningSignature.CurveOf(Spki(key)));
        Assert.False(ProvisioningSignature.Verify(
            Spki(key), Payload, Sign(key, HashAlgorithmName.SHA256)));
    }

    /// <summary>
    /// An allowlist, not a floor: P-521 is stronger than both accepted curves and is still
    /// refused, because nothing here is tested against it and the digest pairing is undefined.
    /// Widening the list is a deliberate edit, not something a holder decides by generating a
    /// key.
    /// </summary>
    [Fact]
    public void A_stronger_curve_off_the_list_is_also_refused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP521);

        Assert.Null(ProvisioningSignature.CurveOf(Spki(key)));
        Assert.False(ProvisioningSignature.Verify(
            Spki(key), Payload, Sign(key, HashAlgorithmName.SHA512)));
    }

    [Fact]
    public void A_non_NIST_256_bit_curve_is_refused_where_the_platform_has_one()
    {
        ECDsa key;
        try
        {
            key = ECDsa.Create(ECCurve.CreateFromFriendlyName("brainpoolP256r1"));
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException
                                      or NotSupportedException)
        {
            return;   // the platform does not carry it; secp256k1 covers the same ground
        }

        using (key)
        {
            Assert.Null(ProvisioningSignature.CurveOf(Spki(key)));
            Assert.False(ProvisioningSignature.Verify(
                Spki(key), Payload, Sign(key, HashAlgorithmName.SHA256)));
        }
    }

    // ── Key encodings and malformed input ────────────────────────────────────

    [Theory]
    [InlineData("P-256")]
    [InlineData("P-384")]
    public void A_key_is_read_as_PEM_or_as_bare_base64_SPKI(string expected)
    {
        using var key = ECDsa.Create(expected == "P-256"
            ? ECCurve.NamedCurves.nistP256
            : ECCurve.NamedCurves.nistP384);

        var digest = expected == "P-256" ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA384;
        var signature = Sign(key, digest);

        foreach (var encoded in new[] { key.ExportSubjectPublicKeyInfoPem(), Spki(key) })
        {
            Assert.Equal(expected, ProvisioningSignature.CurveOf(encoded));
            Assert.True(ProvisioningSignature.Verify(encoded, Payload, signature));
        }
    }

    [Fact]
    public void A_signature_over_a_different_payload_is_refused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var signature = Sign(key, HashAlgorithmName.SHA384, payload: Payload + "x");

        Assert.False(ProvisioningSignature.Verify(Spki(key), Payload, signature));
    }

    [Fact]
    public void Another_holders_signature_is_refused()
    {
        using var enrolled = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var stranger = ECDsa.Create(ECCurve.NamedCurves.nistP384);

        Assert.False(ProvisioningSignature.Verify(
            Spki(enrolled), Payload, Sign(stranger, HashAlgorithmName.SHA384)));
    }

    /// <summary>
    /// Every one of these reaches <c>Verify</c> as an enrolled key, so each must come back
    /// false rather than throwing: an exception out of here is a 500 on a request that should
    /// be answered with the same refusal a wrong signature gets.
    /// </summary>
    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("not base64 at all !!")]
    [InlineData("YWJjZGVm")]                       // valid base64, not a key
    [InlineData("-----BEGIN PUBLIC KEY-----\nnope\n-----END PUBLIC KEY-----")]
    public void A_malformed_key_is_a_refusal_and_not_an_error(string publicKey)
    {
        Assert.Null(ProvisioningSignature.CurveOf(publicKey));
        Assert.False(ProvisioningSignature.Verify(publicKey, Payload, [1, 2, 3]));
    }

    [Fact]
    public void An_RSA_key_is_refused()
    {
        using var rsa = RSA.Create(3072);
        var pem = rsa.ExportSubjectPublicKeyInfoPem();

        Assert.Null(ProvisioningSignature.CurveOf(pem));
        Assert.False(ProvisioningSignature.Verify(pem, Payload, [1, 2, 3]));
    }

    [Fact]
    public void An_empty_signature_is_refused()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP384);

        Assert.False(ProvisioningSignature.Verify(Spki(key), Payload, []));
    }
}
