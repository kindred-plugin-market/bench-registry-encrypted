import Foundation
import CryptoKit
import Security

// Only public identities and signatures leave this process. Never replace a stored key.
func fail(_ message: String) -> Never {
    FileHandle.standardError.write(Data((message + "\n").utf8))
    exit(1)
}
let service = "bench.local-publication.v1"
let account = "signing-ed25519"
func query(_ service: String, _ account: String) -> [String: Any] {
    [kSecClass as String: kSecClassGenericPassword,
     kSecAttrService as String: service, kSecAttrAccount as String: account,
     kSecAttrSynchronizable as String: false]
}
func load(_ service: String, _ account: String) -> Data? {
    var attrs = query(service, account)
    attrs[kSecReturnData as String] = true
    var value: CFTypeRef?
    let status = SecItemCopyMatching(attrs as CFDictionary, &value)
    if status == errSecItemNotFound { return nil }
    guard status == errSecSuccess, let bytes = value as? Data else { fail("Keychain denied access (\(status))") }
    return bytes
}
func signer(_ initialize: Bool) throws -> Curve25519.Signing.PrivateKey {
    if let raw = load(service, account) {
        return try Curve25519.Signing.PrivateKey(rawRepresentation: raw)
    }
    guard initialize else { fail("Publisher key missing") }
    let key = Curve25519.Signing.PrivateKey()
    var attrs = query(service, account)
    attrs[kSecValueData as String] = key.rawRepresentation
    attrs[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    let status = SecItemAdd(attrs as CFDictionary, nil)
    guard status == errSecSuccess else { fail("Keychain write failed (\(status))") }
    return key
}
func hex(_ data: Data) -> String {
    SHA256.hash(data: data).map { String(format:"%02x", $0) }.joined()
}
let mode = CommandLine.arguments.dropFirst().first ?? ""
do {
    switch mode {
    case "init","public":
        let deviceService = "bench.ext-device.com.bench.app.center"
        let deviceAccount = "device-x25519.v1"
        let recipient: Data
        if let item = load(deviceService, deviceAccount) {
            guard let text = String(data:item,encoding:.utf8),
                  let b64 = text.split(separator:":",maxSplits:1).last,
                  let raw = Data(base64Encoded:String(b64)), raw.count == 32 else { fail("Invalid device key") }
            recipient = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation:raw).publicKey.rawRepresentation
            guard text.hasPrefix(hex(recipient)+":") else { fail("Device fingerprint mismatch") }
        } else {
            guard mode == "init" else { fail("Missing device identity") }
            let device = Curve25519.KeyAgreement.PrivateKey()
            recipient = device.publicKey.rawRepresentation
            var attrs = query(deviceService,deviceAccount)
            attrs[kSecValueData as String] = Data((hex(recipient)+":"+device.rawRepresentation.base64EncodedString()).utf8)
            attrs[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            guard SecItemAdd(attrs as CFDictionary, nil) == errSecSuccess else { fail("Device creation failed") }
        }
        let pub = try signer(mode == "init").publicKey.rawRepresentation
        let payload = ["publicKeyB64":pub.base64EncodedString(),
                       "recipient":recipient.base64EncodedString(),
                       "recipientId":hex(recipient)]
        FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject:payload))
    case "sign":
        let bytes = FileHandle.standardInput.readDataToEndOfFile()
        guard bytes.count <= 2*1024*1024,
              bytes.starts(with:Data("bench-registry-v2-sig\n".utf8)) ||
              bytes.starts(with:Data("bench-center-runtime-v1\n".utf8))
        else { fail("Unrecognized signing context") }
        print(try signer(false).signature(for:bytes).base64EncodedString())
    default: fail("Expected init, public or sign")
    }
} catch { fail("Invalid key material or failed signing operation") }
