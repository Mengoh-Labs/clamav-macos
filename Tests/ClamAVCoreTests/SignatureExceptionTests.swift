import Darwin
import Foundation
import Testing
@testable import ClamAVCore

@Suite(.serialized)
struct SignatureExceptionTests {
    @Test func settingsRoundTripPreservesVersionedExactSignatureExceptions() throws {
        var object = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(AVSettings())) as? [String: Any])
        object["signatureExceptions"] = [["version": 1, "id": UUID().uuidString, "signature": "PUA.Test.Exact-1"]]
        let settings = try JSONDecoder().decode(AVSettings.self, from: JSONSerialization.data(withJSONObject: object))
        let saved = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(settings)) as? [String: Any])
        let exceptions = saved["signatureExceptions"] as? [[String: Any]]
        #expect(exceptions?.first?["signature"] as? String == "PUA.Test.Exact-1")
        #expect(exceptions?.first?["version"] as? Int == 1)
    }
}
