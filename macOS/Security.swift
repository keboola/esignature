import Foundation
import Security
import CryptoKit
import LocalAuthentication

struct Failure: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

struct Identity: Identifiable {
    let reference: SecIdentity
    let certificate: SecCertificate
    let name: String
    let id: String

    var issuer: String {
        let fields = SecCertificateCopyValues(certificate, [kSecOIDX509V1IssuerName] as CFArray, nil) as NSDictionary?
        let issuer = fields?[kSecOIDX509V1IssuerName] as? NSDictionary
        let parts = issuer?[kSecPropertyKeyValue] as? [NSDictionary] ?? []
        return parts.first { ($0[kSecPropertyKeyLabel] as? String) == (kSecOIDCommonName as String) }?[kSecPropertyKeyValue] as? String
            ?? parts.compactMap { $0[kSecPropertyKeyValue] as? String }.first(where: { $0.contains("PostSignum") })
            ?? "Vydavatel neuveden"
    }

    var expiration: Date? {
        if #available(macOS 15, *) { return SecCertificateCopyNotValidAfterDate(certificate) as Date? }
        return nil
    }

    var expired: Bool { expiration.map { $0 < Date() } ?? false }

    var label: String {
        let date = expiration?.formatted(.dateTime.day().month().year().locale(Locale(identifier: "cs_CZ")))
        let validity = date.map { (expired ? "vypršel " : "do ") + $0 + " · " } ?? ""
        return "\(name) · \(validity)\(issuer) · \(id.prefix(10))"
    }

    static func list() throws -> [Identity] {
        let query: [CFString: Any] = [
            kSecClass: kSecClassIdentity, kSecReturnRef: true, kSecMatchLimit: kSecMatchLimitAll
        ]
        var items: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &items)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let references = items as? [SecIdentity] else {
            throw Failure("Klíčenka není dostupná (\(status)).")
        }
        var seen = Set<String>()
        return references.compactMap { ref in
            var cert: SecCertificate?
            var cn: CFString?
            guard SecIdentityCopyCertificate(ref, &cert) == errSecSuccess, let cert,
                  SecCertificateCopyCommonName(cert, &cn) == errSecSuccess, let cn else { return nil }
            let fingerprint = SHA256.hash(data: SecCertificateCopyData(cert) as Data)
                .map { String(format: "%02X", $0) }.joined()
            guard seen.insert(fingerprint).inserted else { return nil }
            return Identity(reference: ref, certificate: cert, name: cn as String, id: fingerprint)
        }.sorted {
            if $0.expired != $1.expired { return !$0.expired }
            return $0.name < $1.name
        }
    }

    func chain(online: Bool, postSignum: Bool = false) throws -> [Data] {
        var trust: SecTrust?
        var policies = [SecPolicyCreateBasicX509()]
        if online {
            let flags = kSecRevocationUseAnyAvailableMethod | kSecRevocationRequirePositiveResponse
            guard let policy = SecPolicyCreateRevocation(CFOptionFlags(flags)) else {
                throw Failure("Nelze nastavit kontrolu odvolání.")
            }
            policies.append(policy)
        }
        guard SecTrustCreateWithCertificates(certificate, policies as CFArray, &trust) == errSecSuccess,
              let trust, SecTrustSetNetworkFetchAllowed(trust, online) == errSecSuccess else {
            throw Failure("Nelze nastavit kontrolu certifikátu.")
        }
        if postSignum {
            let resource = Bundle.main.resourceURL!.appendingPathComponent("postsignum_qca4_root.cer")
            let expected = "ac7f7862e685c7a7d9826a58ea32d183d4893fcc8f8fd6d900c9769a987e77f0"
            guard let data = try? Data(contentsOf: resource),
                  SHA256.hash(data: data).map({ String(format: "%02x", $0) }).joined() == expected,
                  let anchor = SecCertificateCreateWithData(nil, data as CFData),
                  SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
                  SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess else {
                throw Failure("Nelze ověřit kořen PostSignum Root QCA 4.")
            }
        }
        guard SecTrustEvaluateWithError(trust, nil),
              let path = SecTrustCopyCertificateChain(trust) as? [SecCertificate], !path.isEmpty else {
            throw Failure(online ? "macOS nepotvrdil důvěryhodnost nebo stav odvolání certifikátu."
                           : "macOS lokálně neověřil certifikát. Zkontrolujte platnost a řetězec v Klíčence.")
        }
        return path.prefix(max(1, path.count - 1)).map { SecCertificateCopyData($0) as Data }
    }

    func authorize(file: String, page: Int) async throws {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              context.biometryType == .touchID else {
            throw Failure("Touch ID není dostupné. Zkontrolujte nastavení Macu.")
        }
        defer { context.invalidate() }
        let reason = "Podepsat \(file), strana \(page + 1), jako \(name) · \(id.prefix(10))"
        guard try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
        else { throw Failure("Podpis nebyl potvrzen.") }
    }

    @available(macOS 15, *)
    func fromArchive(_ data: Data, password: String) throws -> Identity {
        // Never retry without the memory-only option. A normal import writes to the login keychain.
        let options: [CFString: Any] = [kSecImportToMemoryOnly: true, kSecImportExportPassphrase: password]
        var items: CFArray?
        let status = SecPKCS12Import(data as CFData, options as CFDictionary, &items)
        guard status == errSecSuccess, let entries = items as? [NSDictionary] else {
            throw Failure("P12 nelze otevřít. Zkontrolujte heslo a formát souboru (\(status)).")
        }
        for entry in entries {
            guard let object = entry[kSecImportItemIdentity] else { continue }
            let ref = object as! SecIdentity
            var candidate: SecCertificate?
            guard SecIdentityCopyCertificate(ref, &candidate) == errSecSuccess, let candidate,
                  SecCertificateCopyData(candidate) as Data == SecCertificateCopyData(certificate) as Data
            else { continue }
            return Identity(reference: ref, certificate: candidate, name: name, id: id)
        }
        throw Failure("P12 neobsahuje klíč k vybranému certifikátu \(id.prefix(10)). Zkontrolujte profil.")
    }

    private func keyError(_ code: Int) -> Failure {
        switch code {
        case Int(errSecAuthFailed), Int(errSecInteractionNotAllowed):
            return Failure("Klíčenka nepovolila použití klíče (\(code)). Pokud máte původní soubor, zvolte „Podepsat z P12…“. Oprávnění klíče se nezmění.")
        case Int(errSecUserCanceled):
            return Failure("Přístup ke klíči byl zrušen.")
        default:
            return Failure("macOS nemohl použít soukromý klíč (\(code)).")
        }
    }

    func sign(_ attributes: Data, digest: String) throws -> Data {
        var key: SecKey?
        let status = SecIdentityCopyPrivateKey(reference, &key)
        guard status == errSecSuccess, let key else { throw keyError(Int(status)) }
        let algorithms: [String: [SecKeyAlgorithm]] = [
            "sha256": [.rsaSignatureMessagePKCS1v15SHA256, .ecdsaSignatureMessageX962SHA256],
            "sha384": [.rsaSignatureMessagePKCS1v15SHA384, .ecdsaSignatureMessageX962SHA384],
            "sha512": [.rsaSignatureMessagePKCS1v15SHA512, .ecdsaSignatureMessageX962SHA512]
        ]
        guard let algorithm = algorithms[digest]?.first(where: { SecKeyIsAlgorithmSupported(key, .sign, $0) }) else {
            throw Failure("Tento klíč nepodporuje požadovaný podpis (\(digest)).")
        }
        var error: Unmanaged<CFError>?
        guard let value = SecKeyCreateSignature(key, algorithm, attributes as CFData, &error) else {
            guard let cause = error?.takeRetainedValue() else { throw Failure("macOS nedokončil podpis.") }
            throw keyError(CFErrorGetCode(cause))
        }
        return value as Data
    }
}
