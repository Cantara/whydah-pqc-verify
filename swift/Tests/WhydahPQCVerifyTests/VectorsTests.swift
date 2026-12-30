import Foundation
import Testing
@testable import WhydahPQCVerify

/// The shared vectors: every language implementation must agree on them.
private func read(_ name: String) throws -> Data {
    let root = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    return try Data(contentsOf: root.appendingPathComponent("vectors/\(name)"))
}

@Test func vectors() async throws {
    let suite = try JSONSerialization.jsonObject(with: read("cases.json")) as! [String: Any]
    let jwks = try read("jwks.json")
    let now = (suite["now"] as! NSNumber).doubleValue
    let cases = suite["cases"] as! [[String: Any]]
    #expect(cases.count >= 26)
    for c in cases {
        let name = c["name"] as! String
        let accept = Set((c["accept"] as! [String]).map { Algorithm(rawValue: $0)! })
        let verifier = try TokenVerifier(
            issuer: suite["issuer"] as! String, clientId: suite["clientId"] as! String, accept: accept,
            jwks: { jwks }, clock: { Date(timeIntervalSince1970: now) }, warn: { _ in })
        var valid = true
        do { _ = try await verifier.verify(c["token"] as! String, expectedNonce: c["nonce"] as? String) }
        catch is InvalidToken { valid = false }
        #expect(valid == c["valid"] as! Bool, "\(name)")
    }
}
