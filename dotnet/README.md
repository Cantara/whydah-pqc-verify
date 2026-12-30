# .NET

.NET 8+. Uses BouncyCastle for ML-DSA and Ed25519, so it does not depend on what the
operating system supports. Tested on Linux; not yet in a MAUI app.

## Install

Not on NuGet. Reference the project:

```sh
git clone https://github.com/Cantara/whydah-pqc-verify
dotnet add reference whydah-pqc-verify/dotnet/src/Whydah.PqcVerify/Whydah.PqcVerify.csproj
```

## Example

```csharp
using Whydah.PqcVerify;

var (issuer, clientId, idToken) = (args[0], args[1], args[2]);
var nonce = args.Length > 3 ? args[3] : null;

// create once and reuse (register as a singleton): it caches the keys
var verifier = new TokenVerifier(issuer, clientId, [Algorithm.WhydahHybrid400]);
try
{
    var claims = await verifier.VerifyAsync(idToken, nonce);
    Console.WriteLine($"Signed in: {claims.GetProperty("sub")}");
}
catch (InvalidTokenException error)
{
    Console.WriteLine($"Rejected: {error.Message}");
}
```

## API

| Call | Notes |
|---|---|
| `new TokenVerifier(issuer, clientId, accept, jwks?, clock?, warn?)` | `accept` is required: `Algorithm.Rs256`, `.MlDsa65`, `.WhydahHybrid`, `.WhydahHybrid400`. `ArgumentException` on bad configuration |
| `VerifyAsync(token, expectedNonce?, cancellationToken)` | Returns the claims as a `JsonElement` or throws `InvalidTokenException`. Thread safe |

Pass `warn` to send the `RS256` warning to your logger; otherwise it goes to `Trace`.

This is not an ASP.NET Core authentication handler. Call it where you handle the sign-in
callback.

See the [guide](../docs/guide.md) for what is checked and how to migrate.
