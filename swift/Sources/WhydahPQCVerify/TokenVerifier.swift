import Crypto
import CryptoExtras
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// The algorithms an application can choose to accept. See spec/whydah-hybrid-v1.md.
public enum Algorithm: String, Sendable {
    case rs256 = "RS256"
    /// RFC 9964.
    case mlDsa65 = "ML-DSA-65"
    /// Experimental, pre-standard.
    case whydahHybrid = "WHYDAH-ML-DSA-65-Ed25519"
    /// The name Whydah-OAuth2Service 4.0.0 emits. Deprecated.
    case whydahHybrid400 = "ML-DSA-65-Ed25519"
}

/// The token was rejected. The reason never contains the token.
public struct InvalidToken: Error, Equatable {
    public let reason: String
    init(_ reason: String) { self.reason = reason }
}

/// The claims of a verified token.
public struct Claims: @unchecked Sendable {
    public let values: [String: Any]
    public subscript(name: String) -> Any? { values[name] }
}

private let mlDsaPublic = 1952, edPublic = 32, mlDsaSignature = 3309, edSignature = 64
private let skew = 60.0
private let keyLifetime = Duration.seconds(3600), minimumRefetch = Duration.seconds(60)

/// Verifies Whydah ID tokens. Verification only.
public actor TokenVerifier {
    private let issuer: String
    private let clientId: String
    private let accept: Set<Algorithm>
    private let jwks: @Sendable () async throws -> Data
    private let clock: @Sendable () -> Date
    private var keys: [String: [String: String]] = [:]
    private var fetchedAt: ContinuousClock.Instant?

    /// - Parameter accept: required. List only the algorithms this application should trust.
    /// - Parameter jwks: returns the JWKS document. Default: fetched from the issuer over https.
    public init(
        issuer: String, clientId: String, accept: Set<Algorithm>,
        jwks: (@Sendable () async throws -> Data)? = nil,
        clock: @escaping @Sendable () -> Date = { Date() },
        warn: (String) -> Void = { print("WARNING: \($0)") }
    ) throws {
        let trimmed = trimSlash(issuer)
        guard !trimmed.isEmpty, !clientId.isEmpty, !accept.isEmpty else {
            throw InvalidToken("issuer, clientId and accept are required")
        }
        if accept.contains(.rs256), accept.count > 1 {
            warn("RS256 is accepted next to a post-quantum algorithm: a forger only needs to break RS256. "
                + "Remove it when the migration is done.")
        }
        self.issuer = trimmed
        self.clientId = clientId
        self.accept = accept
        self.jwks = try jwks ?? httpJwks(trimmed + "/.well-known/jwks.json")
        self.clock = clock
    }

    /// Returns the claims, or throws `InvalidToken`. `expectedNonce` is nil if none was sent.
    public func verify(_ token: String, expectedNonce: String? = nil) async throws -> Claims {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 3 else { throw InvalidToken("not a compact JWS") }
        let header = try object(decode(parts[0]))
        guard let name = header["alg"] as? String, let alg = Algorithm(rawValue: name), accept.contains(alg)
        else { throw InvalidToken("algorithm not accepted") }
        guard header["crit"] == nil else { throw InvalidToken("critical headers are not supported") }
        guard let kid = header["kid"] as? String else { throw InvalidToken("no kid") }
        let signature = try decode(parts[2])
        let jwk = try await key(kid)
        try check(alg, jwk, Data("\(parts[0]).\(parts[1])".utf8), signature)
        let claims = try object(decode(parts[1]))
        try checkClaims(claims, expectedNonce)
        return Claims(values: claims)
    }

    private func check(_ alg: Algorithm, _ jwk: [String: String], _ message: Data, _ signature: Data) throws {
        guard jwk["alg"] == alg.rawValue || (alg == .rs256 && jwk["alg"] == nil)
        else { throw InvalidToken("key is for another algorithm") }
        guard jwk["kty"] == (alg == .rs256 ? "RSA" : "AKP") else { throw InvalidToken("wrong key type") }
        var valid = false
        do {
            if alg == .rs256 {
                let key = try _RSA.Signing.PublicKey(n: decode(jwk["n"]), e: decode(jwk["e"]))
                guard key.keySizeInBits >= 2048 else { throw InvalidToken("RSA key too small") }
                valid = key.isValidSignature(
                    _RSA.Signing.RSASignature(rawRepresentation: signature),
                    for: SHA256.hash(data: message), padding: .insecurePKCS1v1_5)
            } else {
                let hybrid = alg != .mlDsa65
                let pub = try decode(jwk["pub"])
                guard pub.count == mlDsaPublic + (hybrid ? edPublic : 0),
                    signature.count == mlDsaSignature + (hybrid ? edSignature : 0)
                else { throw InvalidToken("wrong key or signature length") }
                let mlDsa = try MLDSA65.PublicKey(rawRepresentation: Data(pub.prefix(mlDsaPublic)))
                valid = mlDsa.isValidSignature(Data(signature.prefix(mlDsaSignature)), for: message)
                if hybrid {
                    // both are always computed; the token needs both
                    let ed = try Curve25519.Signing.PublicKey(rawRepresentation: Data(pub.suffix(edPublic)))
                    let edValid = ed.isValidSignature(Data(signature.suffix(edSignature)), for: message)
                    valid = valid && edValid
                }
            }
        } catch let error as InvalidToken {
            throw error
        } catch {
            valid = false
        }
        guard valid else { throw InvalidToken("signature invalid") }
    }

    private func checkClaims(_ claims: [String: Any], _ expectedNonce: String?) throws {
        let now = clock().timeIntervalSince1970
        guard let iss = claims["iss"] as? String, trimSlash(iss) == issuer else { throw InvalidToken("wrong issuer") }
        let audiences: [Any] = (claims["aud"] as? [Any]) ?? [claims["aud"] as Any]
        guard audiences.contains(where: { $0 as? String == clientId }) else { throw InvalidToken("wrong audience") }
        if audiences.count > 1 || claims["azp"] != nil {
            guard claims["azp"] as? String == clientId else { throw InvalidToken("wrong authorized party") }
        }
        guard let exp = claims["exp"] as? NSNumber, exp.doubleValue + skew > now
        else { throw InvalidToken("expired or no exp") }
        if let nbf = claims["nbf"] as? NSNumber, nbf.doubleValue - skew > now { throw InvalidToken("not yet valid") }
        if let expectedNonce, claims["nonce"] as? String != expectedNonce { throw InvalidToken("wrong nonce") }
    }

    private func key(_ kid: String) async throws -> [String: String] {
        let age = fetchedAt.map { ContinuousClock.now - $0 }
        let stale = age.map { $0 >= keyLifetime } ?? true
        if stale || (keys[kid] == nil && (age ?? minimumRefetch) >= minimumRefetch) {
            do {
                let document = try object(await jwks())
                guard let list = document["keys"] as? [[String: Any]] else { throw InvalidToken("no keys") }
                var found: [String: [String: String]] = [:]
                for entry in list {
                    let strings = entry.compactMapValues { $0 as? String }
                    if let id = strings["kid"] { found[id] = strings }
                }
                // replaced as a whole, so a withdrawn key stops working
                keys = found
                fetchedAt = .now
            } catch {
                if stale { keys = [:]; fetchedAt = nil } else { fetchedAt = .now }
                throw InvalidToken("cannot read the JWKS")
            }
        }
        guard let key = keys[kid] else { throw InvalidToken("unknown kid") }
        return key
    }
}

private func trimSlash(_ value: String) -> String {
    var result = value
    while result.hasSuffix("/") { result.removeLast() }
    return result
}

private func decode(_ part: String?) throws -> Data {
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    guard let part, !part.isEmpty, part.utf8.count % 4 != 1, part.allSatisfy({ alphabet.contains($0) })
    else { throw InvalidToken("not base64url") }
    var base64 = part.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    base64 += String(repeating: "=", count: (4 - base64.count % 4) % 4)
    guard let data = Data(base64Encoded: base64) else { throw InvalidToken("not base64url") }
    return data
}

private func object(_ data: Data) throws -> [String: Any] {
    guard let value = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
    else { throw InvalidToken("not a JSON object") }
    return value
}

private func httpJwks(_ address: String) throws -> @Sendable () async throws -> Data {
    guard let url = URL(string: address),
        url.scheme == "https" || (url.scheme == "http" && ["localhost", "127.0.0.1"].contains(url.host))
    else { throw InvalidToken("the JWKS must be fetched over https") }
    return {
        var request = URLRequest(url: url)
        request.timeoutInterval = 10
        let (data, response) = try await URLSession.shared.data(for: request)
        // a redirect could lead anywhere, so the answer must come from the address asked for
        guard let http = response as? HTTPURLResponse, http.statusCode == 200, http.url == url
        else { throw InvalidToken("cannot read the JWKS") }
        return data
    }
}
