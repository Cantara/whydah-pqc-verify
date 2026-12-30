# Java, Kotlin and Android

Java 17+, or Android API 26+. Depends on Nimbus JOSE+JWT and BouncyCastle.

## Install

Not on Maven Central. Build it into your local repository:

```sh
git clone https://github.com/Cantara/whydah-pqc-verify
cd whydah-pqc-verify/java && mvn install
```

```xml
<dependency>
  <groupId>net.whydah.sso</groupId>
  <artifactId>whydah-pqc-verify</artifactId>
  <version>0.1.0-SNAPSHOT</version>
</dependency>
```

## Example

```java
import java.util.Map;

import net.whydah.pqc.Algorithm;
import net.whydah.pqc.InvalidTokenException;
import net.whydah.pqc.TokenVerifier;

public class Example {
    public static void main(String[] args) {
        String issuer = args[0], clientId = args[1], idToken = args[2];
        String nonce = args.length > 3 ? args[3] : null;

        // create once and reuse: it caches the keys
        TokenVerifier verifier = TokenVerifier.builder(issuer, clientId)
                .accept(Algorithm.WHYDAH_HYBRID_4_0_0)
                .build();
        try {
            Map<String, Object> claims = verifier.verify(idToken, nonce);
            System.out.println("Signed in: " + claims.get("sub"));
        } catch (InvalidTokenException e) {
            System.out.println("Rejected: " + e.getMessage());
        }
    }
}
```

## API

| Call | Notes |
|---|---|
| `TokenVerifier.builder(issuer, clientId)` | |
| `.accept(Algorithm first, Algorithm... more)` | Required: `RS256`, `ML_DSA_65`, `WHYDAH_HYBRID`, `WHYDAH_HYBRID_4_0_0` |
| `.jwks(JwksSource)` | Supply the JWKS yourself, for a proxy or your own HTTP client |
| `.clock(Clock)` | For tests |
| `.build()` | Throws `IllegalArgumentException` on bad configuration |
| `verify(token, nonce)` | Returns the claims or throws `InvalidTokenException`. Thread safe. May block on a key fetch |

The `RS256` warning goes to `java.util.logging`.

## Kotlin and Android

The same library. The build fails if it calls something Android API 26 does not have. It has
not been run on a device.

Run `mvn install` as above, add `mavenLocal()` to your repositories, then:

```kotlin
dependencies {
    implementation("net.whydah.sso:whydah-pqc-verify:0.1.0-SNAPSHOT")
}
```

```kotlin
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.whydah.pqc.Algorithm
import net.whydah.pqc.TokenVerifier

class SignIn(issuer: String, clientId: String) {
    private val verifier = TokenVerifier.builder(issuer, clientId)
        .accept(Algorithm.WHYDAH_HYBRID_4_0_0)
        .build()

    // verify() may fetch keys over the network, so keep it off the main thread
    suspend fun subject(idToken: String, nonce: String): String =
        withContext(Dispatchers.IO) { verifier.verify(idToken, nonce)["sub"] as String }
}
```

The app needs the `INTERNET` permission.

See the [guide](../docs/guide.md) for what is checked and how to migrate.
