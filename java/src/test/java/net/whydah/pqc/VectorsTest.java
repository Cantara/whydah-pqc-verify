package net.whydah.pqc;

import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import com.nimbusds.jose.util.JSONObjectUtils;

/** The shared vectors: every language implementation must agree on them. */
class VectorsTest {

	private static final Path VECTORS = Path.of("..", "vectors");

	@TestFactory
	Stream<DynamicTest> vectors() throws Exception {
		Map<String, Object> suite = JSONObjectUtils.parse(Files.readString(VECTORS.resolve("cases.json")));
		String jwks = Files.readString(VECTORS.resolve("jwks.json"));
		Clock clock = Clock.fixed(Instant.ofEpochSecond(((Number) suite.get("now")).longValue()), ZoneOffset.UTC);
		return Stream.of(JSONObjectUtils.getJSONObjectArray(suite, "cases"))
				.map(c -> DynamicTest.dynamicTest((String) c.get("name"), () -> {
					List<Algorithm> accept = ((List<?>) c.get("accept")).stream()
							.map(n -> Algorithm.byName((String) n)).toList();
					TokenVerifier v = TokenVerifier
							.builder((String) suite.get("issuer"), (String) suite.get("clientId"))
							.accept(accept.get(0), accept.toArray(Algorithm[]::new))
							.jwks(() -> jwks).clock(clock).build();
					String token = (String) c.get("token");
					String nonce = (String) c.get("nonce");
					if ((Boolean) c.get("valid")) {
						v.verify(token, nonce);
					} else {
						assertThrows(InvalidTokenException.class, () -> v.verify(token, nonce));
					}
				}));
	}
}
