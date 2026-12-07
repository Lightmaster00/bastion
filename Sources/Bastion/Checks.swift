import Foundation
import Security

/// One security setting of the Mac.
struct SecurityCheck: Identifiable {
    enum State { case ok, warning, unknown }
    let id: String
    let title: String
    let detail: String
    let state: State
    let fixURL: String?
}

enum SecurityChecks {
    static func run() -> [SecurityCheck] {
        [firewall(), fileVault(), sip(), gatekeeper(), autoUpdates(), xprotect()]
    }

    static func firewall() -> SecurityCheck {
        let out = Shell.run("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"]) ?? ""
        let on = out.lowercased().contains("enabled") || out.contains("State = 1") || out.contains("State = 2")
        return SecurityCheck(id: "firewall", title: S.cFirewall, detail: on ? S.cFirewallOn : S.cFirewallOff,
                             state: out.isEmpty ? .unknown : (on ? .ok : .warning),
                             fixURL: "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall")
    }

    static func fileVault() -> SecurityCheck {
        let out = Shell.run("/usr/bin/fdesetup", ["status"]) ?? ""
        let on = out.contains("FileVault is On")
        return SecurityCheck(id: "filevault", title: "FileVault", detail: on ? S.cFileVaultOn : S.cFileVaultOff,
                             state: out.isEmpty ? .unknown : (on ? .ok : .warning),
                             fixURL: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension")
    }

    static func sip() -> SecurityCheck {
        let out = Shell.run("/usr/bin/csrutil", ["status"]) ?? ""
        let on = out.contains("enabled.")
        return SecurityCheck(id: "sip", title: S.cSIP, detail: on ? S.cSIPOn : S.cSIPOff,
                             state: out.isEmpty ? .unknown : (on ? .ok : .warning), fixURL: nil)
    }

    static func gatekeeper() -> SecurityCheck {
        let out = Shell.run("/usr/sbin/spctl", ["--status"]) ?? ""
        let on = out.contains("assessments enabled")
        return SecurityCheck(id: "gatekeeper", title: "Gatekeeper", detail: on ? S.cGatekeeperOn : S.cGatekeeperOff,
                             state: out.isEmpty ? .unknown : (on ? .ok : .warning),
                             fixURL: "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension")
    }

    static func autoUpdates() -> SecurityCheck {
        let prefs = UserDefaults(suiteName: "/Library/Preferences/com.apple.SoftwareUpdate")
        let security = prefs?.object(forKey: "CriticalUpdateInstall") as? Bool
        let config = prefs?.object(forKey: "ConfigDataInstall") as? Bool
        let on = (security ?? true) && (config ?? true)
        return SecurityCheck(id: "updates", title: S.cUpdates, detail: on ? S.cUpdatesOn : S.cUpdatesOff,
                             state: on ? .ok : .warning,
                             fixURL: "x-apple.systempreferences:com.apple.Software-Update-Settings.extension")
    }

    static func xprotect() -> SecurityCheck {
        let loaded = RuleLoader.load()
        let version = loaded.version.map { S.cXProtectVersion($0) } ?? S.cXProtectMissing
        return SecurityCheck(id: "xprotect", title: "XProtect", detail: version,
                             state: loaded.version == nil ? .unknown : .ok, fixURL: nil)
    }
}

// MARK: - VirusTotal

/// Hash lookups on VirusTotal. Only the SHA-256 of a file is sent, never the file.
enum VirusTotal {
    struct Verdict: Equatable {
        let malicious: Int
        let suspicious: Int
        let harmless: Int
        let undetected: Int
        let link: URL?

        var total: Int { malicious + suspicious + harmless + undetected }
    }

    enum LookupError: LocalizedError {
        case noKey, notFound, rateLimited, http(Int)

        var errorDescription: String? {
            switch self {
            case .noKey: return S.vtNoKey
            case .notFound: return S.vtNotFound
            case .rateLimited: return S.vtRateLimited
            case .http(let c): return "HTTP \(c)"
            }
        }
    }

    static func lookup(sha256: String) async throws -> Verdict {
        guard let key = Keychain.read("virustotal"), !key.isEmpty else { throw LookupError.noKey }
        guard let url = URL(string: "https://www.virustotal.com/api/v3/files/\(sha256)") else { throw LookupError.notFound }
        var request = URLRequest(url: url)
        request.setValue(key, forHTTPHeaderField: "x-apikey")
        let (data, response) = try await URLSession.shared.data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if status == 404 { throw LookupError.notFound }
        if status == 429 { throw LookupError.rateLimited }
        guard status == 200 else { throw LookupError.http(status) }
        return try parse(data, sha256: sha256)
    }

    static func parse(_ data: Data, sha256: String) throws -> Verdict {
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let attributes = (json["data"] as? [String: Any])?["attributes"] as? [String: Any],
              let stats = attributes["last_analysis_stats"] as? [String: Any] else { throw LookupError.notFound }
        func n(_ k: String) -> Int { (stats[k] as? NSNumber)?.intValue ?? 0 }
        return Verdict(malicious: n("malicious"), suspicious: n("suspicious"), harmless: n("harmless"),
                       undetected: n("undetected"), link: URL(string: "https://www.virustotal.com/gui/file/\(sha256)"))
    }
}

/// The VirusTotal key is kept in the login keychain, not in the preferences.
enum Keychain {
    private static let service = "com.lightmaster.bastion"

    static func read(_ account: String) -> String? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                    kSecAttrAccount as String: account, kSecReturnData as String: true]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess, let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func write(_ account: String, _ value: String) {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                   kSecAttrAccount as String: account]
        SecItemDelete(base as CFDictionary)
        guard !value.isEmpty else { return }
        var add = base
        add[kSecValueData as String] = Data(value.utf8)
        SecItemAdd(add as CFDictionary, nil)
    }
}
