using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Whydah.PqcVerify;

/// <summary>The algorithm names an application can choose to accept. See spec/whydah-hybrid-v1.md.</summary>
public static class Algorithm
{
    public const string Rs256 = "RS256";
    /// <summary>RFC 9964.</summary>
    public const string MlDsa65 = "ML-DSA-65";
    /// <summary>Experimental, pre-standard.</summary>
    public const string WhydahHybrid = "WHYDAH-ML-DSA-65-Ed25519";
    /// <summary>The name Whydah-OAuth2Service 4.0.0 emits. Deprecated.</summary>
    public const string WhydahHybrid400 = "ML-DSA-65-Ed25519";

    internal static readonly string[] Supported = [Rs256, MlDsa65, WhydahHybrid, WhydahHybrid400];
}

/// <summary>The token was rejected. The message never contains the token.</summary>
public sealed class InvalidTokenException(string reason) : Exception(reason);

/// <summary>Verifies Whydah ID tokens. Verification only. Thread safe.</summary>
public sealed partial class TokenVerifier
{
    private const int MlDsaPub = 1952, EdPub = 32, MlDsaSig = 3309, EdSig = 64;
    private const long Skew = 60;
    private static readonly TimeSpan KeyTtl = TimeSpan.FromHours(1), MinRefetch = TimeSpan.FromMinutes(1);
    private static readonly HttpClient Http = new(new HttpClientHandler { AllowAutoRedirect = false })
    {
        Timeout = TimeSpan.FromSeconds(10),
    };

    [GeneratedRegex(@"\A[A-Za-z0-9_-]+\z")]
    private static partial Regex Base64UrlPattern();

    private readonly string _issuer;
    private readonly string _clientId;
    private readonly HashSet<string> _accept;
    private readonly Func<CancellationToken, Task<string>> _jwks;
    private readonly TimeProvider _clock;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private Dictionary<string, JsonElement> _keys = [];
    private long? _fetchedAt;

    /// <param name="accept">Required. List only the algorithms this application should trust.</param>
    /// <param name="jwks">Returns the JWKS document. Default: fetched from the issuer over https.</param>
    /// <param name="warn">Receives the warning about accepting RS256 next to post-quantum.</param>
    public TokenVerifier(string issuer, string clientId, IEnumerable<string> accept,
        Func<CancellationToken, Task<string>>? jwks = null, TimeProvider? clock = null, Action<string>? warn = null)
    {
        _accept = [.. accept];
        if (string.IsNullOrWhiteSpace(issuer) || string.IsNullOrWhiteSpace(clientId) || _accept.Count == 0)
            throw new ArgumentException("issuer, clientId and accept are required");
        if (_accept.Except(Algorithm.Supported).Any())
            throw new ArgumentException("unsupported algorithm in accept");
        if (_accept.Contains(Algorithm.Rs256) && _accept.Count > 1)
            (warn ?? (m => System.Diagnostics.Trace.TraceWarning(m)))(
                "RS256 is accepted next to a post-quantum algorithm: a forger only needs to break RS256. " +
                "Remove it when the migration is done.");
        _issuer = issuer.TrimEnd('/');
        _clientId = clientId;
        _jwks = jwks ?? HttpJwks(_issuer + "/.well-known/jwks.json");
        _clock = clock ?? TimeProvider.System;
    }

    /// <summary>Returns the claims, or throws <see cref="InvalidTokenException"/>.</summary>
    /// <param name="expectedNonce">Null if no nonce was sent.</param>
    public async Task<JsonElement> VerifyAsync(string token, string? expectedNonce = null,
        CancellationToken cancellationToken = default)
    {
        var parts = token?.Split('.') ?? [];
        if (parts.Length != 3) throw new InvalidTokenException("not a compact JWS");
        var header = ParseObject(Decode(parts[0]));
        var alg = Text(header, "alg");
        if (alg is null || !_accept.Contains(alg)) throw new InvalidTokenException("algorithm not accepted");
        if (header.TryGetProperty("crit", out _))
            throw new InvalidTokenException("critical headers are not supported");
        var kid = Text(header, "kid") ?? throw new InvalidTokenException("no kid");
        var signature = Decode(parts[2]);
        var jwk = await KeyAsync(kid, cancellationToken).ConfigureAwait(false);
        CheckSignature(alg, jwk, Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), signature);
        var claims = ParseObject(Decode(parts[1]));
        CheckClaims(claims, expectedNonce);
        return claims;
    }

    private static void CheckSignature(string alg, JsonElement jwk, byte[] message, byte[] signature)
    {
        var rs256 = alg == Algorithm.Rs256;
        var hasKeyAlg = jwk.TryGetProperty("alg", out _);
        if (!(Text(jwk, "alg") == alg || (rs256 && !hasKeyAlg)))
            throw new InvalidTokenException("key is for another algorithm");
        if (Text(jwk, "kty") != (rs256 ? "RSA" : "AKP")) throw new InvalidTokenException("wrong key type");
        bool ok;
        try
        {
            if (rs256)
            {
                using var rsa = RSA.Create();
                rsa.ImportParameters(new RSAParameters
                {
                    Modulus = Decode(Text(jwk, "n")),
                    Exponent = Decode(Text(jwk, "e")),
                });
                if (rsa.KeySize < 2048) throw new InvalidTokenException("RSA key too small");
                ok = rsa.VerifyData(message, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
            else
            {
                var hybrid = alg != Algorithm.MlDsa65;
                var pub = Decode(Text(jwk, "pub"));
                if (pub.Length != MlDsaPub + (hybrid ? EdPub : 0) || signature.Length != MlDsaSig + (hybrid ? EdSig : 0))
                    throw new InvalidTokenException("wrong key or signature length");
                ok = MlDsa(pub[..MlDsaPub], message, signature[..MlDsaSig]);
                // both are always computed; the token needs both
                if (hybrid) ok &= Ed25519(pub, message, signature[MlDsaSig..]);
            }
        }
        catch (InvalidTokenException) { throw; }
        catch (Exception) { ok = false; }
        if (!ok) throw new InvalidTokenException("signature invalid");
    }

    private static bool MlDsa(byte[] pub, byte[] message, byte[] signature)
    {
        var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic: false);
        verifier.Init(false, MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, pub));
        verifier.BlockUpdate(message, 0, message.Length);
        return verifier.VerifySignature(signature);
    }

    private static bool Ed25519(byte[] hybridPub, byte[] message, byte[] signature)
    {
        var verifier = new Ed25519Signer();
        verifier.Init(false, new Ed25519PublicKeyParameters(hybridPub, MlDsaPub));
        verifier.BlockUpdate(message, 0, message.Length);
        return verifier.VerifySignature(signature);
    }

    private void CheckClaims(JsonElement claims, string? expectedNonce)
    {
        var now = _clock.GetUtcNow().ToUnixTimeSeconds();
        if (Text(claims, "iss")?.TrimEnd('/') != _issuer) throw new InvalidTokenException("wrong issuer");
        var audiences = new List<string?>();
        if (claims.TryGetProperty("aud", out var aud))
        {
            if (aud.ValueKind == JsonValueKind.Array)
                audiences.AddRange(aud.EnumerateArray().Select(a => a.ValueKind == JsonValueKind.String ? a.GetString() : null));
            else if (aud.ValueKind == JsonValueKind.String)
                audiences.Add(aud.GetString());
        }
        if (!audiences.Contains(_clientId)) throw new InvalidTokenException("wrong audience");
        if ((audiences.Count > 1 || claims.TryGetProperty("azp", out _)) && Text(claims, "azp") != _clientId)
            throw new InvalidTokenException("wrong authorized party");
        if (Number(claims, "exp") is not { } expires || expires + Skew <= now)
            throw new InvalidTokenException("expired or no exp");
        if (Number(claims, "nbf") is { } notBefore && notBefore - Skew > now)
            throw new InvalidTokenException("not yet valid");
        if (expectedNonce is not null && Text(claims, "nonce") != expectedNonce)
            throw new InvalidTokenException("wrong nonce");
    }

    private async Task<JsonElement> KeyAsync(string kid, CancellationToken cancellationToken)
    {
        await _lock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var age = _fetchedAt is { } at ? _clock.GetElapsedTime(at) : TimeSpan.MaxValue;
            var stale = age >= KeyTtl;
            if (stale || (!_keys.ContainsKey(kid) && age >= MinRefetch))
            {
                try
                {
                    using var document = JsonDocument.Parse(await _jwks(cancellationToken).ConfigureAwait(false));
                    var found = new Dictionary<string, JsonElement>();
                    foreach (var key in document.RootElement.GetProperty("keys").EnumerateArray())
                        if (key.ValueKind == JsonValueKind.Object && Text(key, "kid") is { } id)
                            found[id] = key.Clone();
                    // replaced as a whole, so a withdrawn key stops working
                    _keys = found;
                    _fetchedAt = _clock.GetTimestamp();
                }
                catch (Exception e) when (!cancellationToken.IsCancellationRequested)
                {
                    if (stale) { _keys = []; _fetchedAt = null; }
                    else _fetchedAt = _clock.GetTimestamp();
                    throw new InvalidTokenException($"cannot read the JWKS ({e.GetType().Name})");
                }
            }
            return _keys.TryGetValue(kid, out var match) ? match : throw new InvalidTokenException("unknown kid");
        }
        finally
        {
            _lock.Release();
        }
    }

    private static byte[] Decode(string? part)
    {
        if (part is null || !Base64UrlPattern().IsMatch(part) || part.Length % 4 == 1)
            throw new InvalidTokenException("not base64url");
        var padded = part.Replace('-', '+').Replace('_', '/').PadRight((part.Length + 3) / 4 * 4, '=');
        return Convert.FromBase64String(padded);
    }

    private static JsonElement ParseObject(byte[] json)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind == JsonValueKind.Object) return document.RootElement.Clone();
        }
        catch (JsonException)
        {
            // reported below
        }
        throw new InvalidTokenException("not a JSON object");
    }

    private static string? Text(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static double? Number(JsonElement o, string name) =>
        o.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number ? v.GetDouble() : null;

    private static Func<CancellationToken, Task<string>> HttpJwks(string url)
    {
        var uri = new Uri(url);
        if (uri.Scheme != Uri.UriSchemeHttps && !(uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback))
            throw new ArgumentException("the JWKS must be fetched over https");
        return token => Http.GetStringAsync(uri, token);
    }
}
