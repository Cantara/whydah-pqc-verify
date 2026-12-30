package net.whydah.pqc;

import java.math.BigInteger;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.RSAPublicKeySpec;
import java.time.Clock;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.logging.Logger;
import java.util.regex.Pattern;

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;

import com.nimbusds.jose.util.JSONObjectUtils;

/**
 * Verifies Whydah ID tokens. See spec/whydah-hybrid-v1.md. Verification only.
 *
 * <pre>
 * TokenVerifier v = TokenVerifier.builder("https://sso.example.com/oauth2", "my-client-id")
 *         .accept(Algorithm.WHYDAH_HYBRID)
 *         .build();
 * Map&lt;String, Object&gt; claims = v.verify(idToken, expectedNonce);
 * </pre>
 */
public final class TokenVerifier {

	private static final int MLDSA_PUB = 1952, ED_PUB = 32, MLDSA_SIG = 3309, ED_SIG = 64;
	private static final long SKEW = 60;
	private static final long KEY_TTL_MILLIS = 3_600_000, MIN_REFETCH_MILLIS = 60_000;
	private static final Pattern BASE64URL = Pattern.compile("[A-Za-z0-9_-]+");
	private static final Logger LOG = Logger.getLogger(TokenVerifier.class.getName());

	/** Supplies the JWKS document as JSON. */
	public interface JwksSource {
		String fetch() throws Exception;
	}

	private final String issuer;
	private final String clientId;
	private final Set<Algorithm> accept;
	private final JwksSource jwks;
	private final Clock clock;
	private Map<String, Map<String, Object>> keys = Collections.emptyMap();
	private long fetchedAt = -1;

	private TokenVerifier(Builder b) {
		this.issuer = stripSlash(b.issuer);
		this.clientId = b.clientId;
		this.accept = b.accept;
		this.jwks = b.jwks != null ? b.jwks : httpJwks(issuer + "/.well-known/jwks.json");
		this.clock = b.clock;
	}

	public static Builder builder(String issuer, String clientId) {
		return new Builder(issuer, clientId);
	}

	public static final class Builder {
		private final String issuer;
		private final String clientId;
		private Set<Algorithm> accept = Collections.emptySet();
		private JwksSource jwks;
		private Clock clock = Clock.systemUTC();

		private Builder(String issuer, String clientId) {
			this.issuer = issuer;
			this.clientId = clientId;
		}

		/** Required. List only the algorithms this application should trust. */
		public Builder accept(Algorithm first, Algorithm... more) {
			var set = new java.util.HashSet<>(Arrays.asList(more));
			set.add(first);
			this.accept = Collections.unmodifiableSet(set);
			return this;
		}

		public Builder jwks(JwksSource source) {
			this.jwks = source;
			return this;
		}

		public Builder clock(Clock clock) {
			this.clock = clock;
			return this;
		}

		public TokenVerifier build() {
			if (issuer == null || issuer.trim().isEmpty() || clientId == null || clientId.trim().isEmpty() || accept.isEmpty()) {
				throw new IllegalArgumentException("issuer, clientId and accept are required");
			}
			if (accept.contains(Algorithm.RS256) && accept.size() > 1) {
				LOG.warning("RS256 is accepted next to a post-quantum algorithm: a forger only needs to break RS256. "
								+ "Remove it when the migration is done.");
			}
			return new TokenVerifier(this);
		}
	}

	/** Returns the claims, or throws. {@code expectedNonce} may be null if none was sent. */
	public Map<String, Object> verify(String token, String expectedNonce) throws InvalidTokenException {
		String[] parts = token == null ? new String[0] : token.split("\\.", -1);
		if (parts.length != 3) {
			throw new InvalidTokenException("not a compact JWS");
		}
		Map<String, Object> header = object(decode(parts[0]));
		Algorithm alg = header.get("alg") instanceof String name ? Algorithm.byName(name) : null;
		if (alg == null || !accept.contains(alg)) {
			throw new InvalidTokenException("algorithm not accepted");
		}
		if (header.containsKey("crit")) {
			throw new InvalidTokenException("critical headers are not supported");
		}
		if (!(header.get("kid") instanceof String kid)) {
			throw new InvalidTokenException("no kid");
		}
		byte[] signature = decode(parts[2]);
		byte[] message = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
		checkSignature(alg, key(kid), message, signature);
		Map<String, Object> claims = object(decode(parts[1]));
		checkClaims(claims, expectedNonce);
		return claims;
	}

	private void checkSignature(Algorithm alg, Map<String, Object> jwk, byte[] message, byte[] sig)
			throws InvalidTokenException {
		Object keyAlg = jwk.get("alg");
		if (!(alg.jwsName().equals(keyAlg) || (alg == Algorithm.RS256 && keyAlg == null))) {
			throw new InvalidTokenException("key is for another algorithm");
		}
		if (!(alg == Algorithm.RS256 ? "RSA" : "AKP").equals(jwk.get("kty"))) {
			throw new InvalidTokenException("wrong key type");
		}
		boolean ok;
		try {
			if (alg == Algorithm.RS256) {
				ok = rsa(jwk, message, sig);
			} else {
				boolean hybrid = alg != Algorithm.ML_DSA_65;
				byte[] pub = decode((String) jwk.get("pub"));
				if (pub.length != MLDSA_PUB + (hybrid ? ED_PUB : 0) || sig.length != MLDSA_SIG + (hybrid ? ED_SIG : 0)) {
					throw new InvalidTokenException("wrong key or signature length");
				}
				ok = mldsa(Arrays.copyOf(pub, MLDSA_PUB), message, Arrays.copyOf(sig, MLDSA_SIG));
				if (hybrid) {
					// both are always computed; the token needs both
					ok &= ed25519(pub, message, Arrays.copyOfRange(sig, MLDSA_SIG, sig.length));
				}
			}
		} catch (InvalidTokenException e) {
			throw e;
		} catch (Exception e) {
			ok = false;
		}
		if (!ok) {
			throw new InvalidTokenException("signature invalid");
		}
	}

	private static boolean rsa(Map<String, Object> jwk, byte[] message, byte[] sig) throws Exception {
		BigInteger n = new BigInteger(1, decode((String) jwk.get("n")));
		BigInteger e = new BigInteger(1, decode((String) jwk.get("e")));
		if (n.bitLength() < 2048) {
			throw new InvalidTokenException("RSA key too small");
		}
		Signature v = Signature.getInstance("SHA256withRSA");
		v.initVerify(KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e)));
		v.update(message);
		return v.verify(sig);
	}

	private static boolean mldsa(byte[] pub, byte[] message, byte[] sig) {
		MLDSASigner v = new MLDSASigner();
		v.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, pub));
		v.update(message, 0, message.length);
		return v.verifySignature(sig);
	}

	private static boolean ed25519(byte[] hybridPub, byte[] message, byte[] sig) {
		Ed25519Signer v = new Ed25519Signer();
		v.init(false, new Ed25519PublicKeyParameters(hybridPub, MLDSA_PUB));
		v.update(message, 0, message.length);
		return v.verifySignature(sig);
	}

	private void checkClaims(Map<String, Object> claims, String expectedNonce) throws InvalidTokenException {
		long now = clock.instant().getEpochSecond();
		if (!(claims.get("iss") instanceof String iss) || !issuer.equals(stripSlash(iss))) {
			throw new InvalidTokenException("wrong issuer");
		}
		Object aud = claims.get("aud");
		List<?> audiences = aud instanceof List<?> list ? list : Collections.singletonList(aud);
		if (!audiences.contains(clientId)) {
			throw new InvalidTokenException("wrong audience");
		}
		if ((audiences.size() > 1 || claims.containsKey("azp")) && !clientId.equals(claims.get("azp"))) {
			throw new InvalidTokenException("wrong authorized party");
		}
		if (!(claims.get("exp") instanceof Number exp) || exp.longValue() + SKEW <= now) {
			throw new InvalidTokenException("expired or no exp");
		}
		if (claims.get("nbf") instanceof Number nbf && nbf.longValue() - SKEW > now) {
			throw new InvalidTokenException("not yet valid");
		}
		if (expectedNonce != null && !expectedNonce.equals(claims.get("nonce"))) {
			throw new InvalidTokenException("wrong nonce");
		}
	}

	private synchronized Map<String, Object> key(String kid) throws InvalidTokenException {
		long now = System.nanoTime() / 1_000_000;
		boolean stale = fetchedAt < 0 || now - fetchedAt >= KEY_TTL_MILLIS;
		if (stale || (!keys.containsKey(kid) && now - fetchedAt >= MIN_REFETCH_MILLIS)) {
			try {
				// replaced as a whole, so a withdrawn key stops working
				keys = parseKeys(jwks.fetch());
				fetchedAt = now;
			} catch (Exception e) {
				if (stale) {
					keys = Collections.emptyMap();
					fetchedAt = -1;
				} else {
					fetchedAt = now;
				}
				throw new InvalidTokenException("cannot read the JWKS (" + e.getClass().getSimpleName() + ")");
			}
		}
		Map<String, Object> key = keys.get(kid);
		if (key == null) {
			throw new InvalidTokenException("unknown kid");
		}
		return key;
	}

	private static Map<String, Map<String, Object>> parseKeys(String json) throws Exception {
		Map<String, Map<String, Object>> found = new HashMap<>();
		for (Map<String, Object> jwk : JSONObjectUtils.getJSONObjectArray(JSONObjectUtils.parse(json), "keys")) {
			if (jwk.get("kid") instanceof String kid) {
				found.put(kid, jwk);
			}
		}
		return found;
	}

	private static byte[] decode(String part) throws InvalidTokenException {
		if (part == null || !BASE64URL.matcher(part).matches() || part.length() % 4 == 1) {
			throw new InvalidTokenException("not base64url");
		}
		return Base64.getUrlDecoder().decode(part);
	}

	private static Map<String, Object> object(byte[] json) throws InvalidTokenException {
		try {
			Map<String, Object> value = JSONObjectUtils.parse(new String(json, StandardCharsets.UTF_8));
			if (value != null) {
				return value;
			}
		} catch (java.text.ParseException e) {
			// reported below
		}
		throw new InvalidTokenException("not a JSON object");
	}

	private static String stripSlash(String s) {
		return s == null ? null : s.replaceAll("/+$", "");
	}

	private static JwksSource httpJwks(String url) {
		if (!(url.startsWith("https://") || url.startsWith("http://localhost") || url.startsWith("http://127.0.0.1"))) {
			throw new IllegalArgumentException("the JWKS must be fetched over https");
		}
		return () -> {
			HttpURLConnection c = (HttpURLConnection) URI.create(url).toURL().openConnection();
			c.setConnectTimeout(5_000);
			c.setReadTimeout(10_000);
			c.setInstanceFollowRedirects(false);
			try {
				if (c.getResponseCode() != 200) {
					throw new IllegalStateException("HTTP " + c.getResponseCode());
				}
				try (InputStream in = c.getInputStream()) {
					ByteArrayOutputStream body = new ByteArrayOutputStream();
					byte[] buffer = new byte[8192];
					for (int n; (n = in.read(buffer)) >= 0;) {
						body.write(buffer, 0, n);
					}
					return new String(body.toByteArray(), StandardCharsets.UTF_8);
				}
			} finally {
				c.disconnect();
			}
		};
	}
}
