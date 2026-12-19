import SwiftUI
import Security

// Built only as a separate test executable. No keychain writes and no real identity selection.
@main
struct Synthetic {
    struct Fixture: Decodable {
        let cert, rsa, pdf, p12, other: Data
        let password: String
    }

    @MainActor static func main() throws {
        _ = NSApplication.shared
        let input = try JSONDecoder().decode(Fixture.self, from: FileHandle.standardInput.readDataToEndOfFile())
        let attrs: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPrivate]
        guard let cert = SecCertificateCreateWithData(nil, input.cert as CFData),
              let key = SecKeyCreateWithData(input.rsa as CFData, attrs as CFDictionary, nil),
              let ref = SecIdentityCreate(nil, cert, key) else { throw Failure("Invalid synthetic identity") }
        let identity = Identity(reference: ref, certificate: cert, name: "Jan Novák", id: "fixture")
        guard (try? identity.chain(online: false)) == nil else { throw Failure("Unexpectedly trusted fixture") }
        let page = try Engine.run(Request(pdf: input.pdf, page: 1))
        guard page.width == 842, page.count == 2, page.image != nil else { throw Failure("Invalid preview") }
        let profile = Profile(caption: "Zkušební profil")
        let mark = try Mark(profile: profile, name: identity.name, date: Date()).png()
        let request = Request(pdf: input.pdf, page: 1, x: 50, y: 80, mark: mark, chain: [input.cert])
        let selected: Identity
        if #available(macOS 15, *) {
            guard (try? identity.fromArchive(input.other, password: input.password)) == nil,
                  (try? identity.fromArchive(input.p12, password: "wrong")) == nil else {
                throw Failure("Unexpected archive acceptance")
            }
            selected = try identity.fromArchive(input.p12, password: input.password)
        } else {
            selected = identity
        }
        let signed = try Engine.run(request, sign: selected.sign)
        guard let result = signed.result else { throw Failure("Missing signed document") }
        try FileHandle.standardOutput.write(contentsOf: result)
    }
}
