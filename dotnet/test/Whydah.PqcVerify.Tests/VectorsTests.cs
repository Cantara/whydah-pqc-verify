using System.Text.Json;
using Xunit;

namespace Whydah.PqcVerify.Tests;

/// <summary>The shared vectors: every language implementation must agree on them.</summary>
public class VectorsTests
{
    private static string Read(string name)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "vectors", name))) dir = dir.Parent;
        return File.ReadAllText(Path.Combine(dir!.FullName, "vectors", name));
    }

    private sealed class Fixed(long now) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.FromUnixTimeSeconds(now);
    }

    public static TheoryData<string> Names()
    {
        var data = new TheoryData<string>();
        using var suite = JsonDocument.Parse(Read("cases.json"));
        foreach (var c in suite.RootElement.GetProperty("cases").EnumerateArray())
            data.Add(c.GetProperty("name").GetString()!);
        return data;
    }

    [Theory]
    [MemberData(nameof(Names))]
    public async Task Vector(string name)
    {
        using var suite = JsonDocument.Parse(Read("cases.json"));
        var root = suite.RootElement;
        var c = root.GetProperty("cases").EnumerateArray().Single(x => x.GetProperty("name").GetString() == name);
        var jwks = Read("jwks.json");
        var verifier = new TokenVerifier(
            root.GetProperty("issuer").GetString()!, root.GetProperty("clientId").GetString()!,
            c.GetProperty("accept").EnumerateArray().Select(a => a.GetString()!),
            _ => Task.FromResult(jwks), new Fixed(root.GetProperty("now").GetInt64()), _ => { });
        var verify = () => verifier.VerifyAsync(c.GetProperty("token").GetString()!, c.GetProperty("nonce").GetString());
        if (c.GetProperty("valid").GetBoolean())
            Assert.Equal("alice", (await verify()).GetProperty("sub").GetString());
        else
            await Assert.ThrowsAsync<InvalidTokenException>(verify);
    }
}
