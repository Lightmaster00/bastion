import CryptoKit
import Foundation
import Security

// MARK: - Code signatures

struct SignatureInfo: Equatable {
    enum Status: Equatable { case apple, developerID, appStore, adHoc, unsigned, invalid }
    let status: Status
    let teamID: String?
    let signer: String?

    var isTrusted: Bool { [.apple, .developerID, .appStore].contains(status) }
}

enum CodeSign {
    static func info(_ url: URL) -> SignatureInfo {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else {
            return SignatureInfo(status: .unsigned, teamID: nil, signer: nil)
        }
        var cfInfo: CFDictionary?
        SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &cfInfo)
        let dict = cfInfo as? [String: Any] ?? [:]
        guard dict[kSecCodeInfoIdentifier as String] != nil else {
            return SignatureInfo(status: .unsigned, teamID: nil, signer: nil)
        }
        let team = dict[kSecCodeInfoTeamIdentifier as String] as? String
        let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate] ?? []
        let signer = certs.first.flatMap { SecCertificateCopySubjectSummary($0) as String? }
        // kSecCSCheckAllArchitectures | kSecCSStrictValidate
        guard SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: (1 << 0) | (1 << 4)), nil) == errSecSuccess else {
            return SignatureInfo(status: .invalid, teamID: team, signer: signer)
        }
        if certs.isEmpty { return SignatureInfo(status: .adHoc, teamID: team, signer: nil) }
        if satisfies(code, "anchor apple") { return SignatureInfo(status: .apple, teamID: team, signer: signer) }
        if satisfies(code, "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists") {
            return SignatureInfo(status: .appStore, teamID: team, signer: signer)
        }
        if satisfies(code, "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists") {
            return SignatureInfo(status: .developerID, teamID: team, signer: signer)
        }
        return SignatureInfo(status: .adHoc, teamID: team, signer: signer)
    }

    private static func satisfies(_ code: SecStaticCode, _ text: String) -> Bool {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess, let requirement else { return false }
        return SecStaticCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    static func sha256(_ url: URL) -> String? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        var hasher = SHA256()
        while let chunk = try? handle.read(upToCount: 1 << 20), !chunk.isEmpty { hasher.update(data: chunk) }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}

// MARK: - Rules

enum RuleLoader {
    /// XProtect's rules live in one of these places depending on the macOS version.
    static let xprotectPaths = [
        "/private/var/protected/xprotect/XProtect.bundle/Contents/Resources/XProtect.yara",
        "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.yara",
    ]

    struct Loaded {
        let set: Yara.RuleSet
        let source: String
        let version: String?
    }

    static func load() -> Loaded {
        var combined = Yara.RuleSet()
        var source = "—"
        var version: String?
        for path in xprotectPaths {
            guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { continue }
            let set = Yara.compile(text)
            combined.rules += set.rules
            combined.skipped += set.skipped
            source = path
            let plist = URL(fileURLWithPath: path).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Info.plist")
            if let info = NSDictionary(contentsOf: plist) { version = info["CFBundleShortVersionString"] as? String }
            break
        }
        let own = Yara.compile(BuiltInRules.source)
        combined.rules += own.rules
        combined.skipped += own.skipped
        return Loaded(set: combined, source: source, version: version)
    }
}

/// A few generic rules of Bastion's own, on top of XProtect.
enum BuiltInRules {
    static let source = #"""
    private rule BastionMacho
    {
        condition:
            uint32(0) == 0xfeedface or uint32(0) == 0xcefaedfe or uint32(0) == 0xfeedfacf or uint32(0) == 0xcffaedfe or uint32(0) == 0xcafebabe or uint32(0) == 0xbebafeca
    }

    rule Bastion_Script_DownloadAndRun
    {
        meta:
            description = "Script that downloads and runs code from the internet in one go"
        strings:
            $a = /curl[^\n|]{0,200}\|\s*(ba|z)?sh/
            $b = /base64 (-d|--decode)[^\n|]{0,80}\|\s*(ba|z)?sh/
            $shebang = "#!"
        condition:
            $shebang at 0 and filesize < 200KB and ($a or $b)
    }

    rule Bastion_Stealer_BrowserAndKeychain
    {
        meta:
            description = "Reads browser passwords and the keychain, like info-stealers"
        strings:
            $k1 = "login.keychain-db"
            $c1 = "Login Data"
            $c2 = "Cookies"
            $w1 = "Exodus"
            $w2 = "Electrum"
            $w3 = "MetaMask"
            $p = "osascript"
        condition:
            BastionMacho and filesize < 30MB and $k1 and ($c1 or $c2) and 2 of ($w*) and $p
    }
    """#
}

// MARK: - Scanning

struct Detection: Identifiable, Hashable {
    let url: URL
    let rule: String
    let detail: String
    var id: String { url.path + "|" + rule }
}

enum ScanScope { case quick, full, custom([URL]) }

enum FileScanner {
    static let maxSize = 64 * 1_048_576

    /// Folders of the quick scan (where malware usually lands or hides).
    static func quickRoots() -> [URL] {
        let home = FileManager.default.homeDirectoryForCurrentUser
        var roots = ["Downloads", "Desktop", "Library/LaunchAgents", "Library/Application Support", "Library/Containers/com.apple.mail/Data/Library/Mail Downloads"]
            .map { home.appendingPathComponent($0) }
        roots += ["/Applications", "/Users/Shared", "/Library/LaunchAgents", "/Library/LaunchDaemons",
                  "/Library/Application Support", "/private/tmp", "/private/var/tmp"].map { URL(fileURLWithPath: $0) }
        // The programs started by launch items, wherever they are.
        roots += PersistenceScanner.launchItems().compactMap { $0.program.map(URL.init(fileURLWithPath:)) }
        return roots
    }

    static func roots(for scope: ScanScope) -> [URL] {
        switch scope {
        case .quick: return quickRoots()
        case .full: return [FileManager.default.homeDirectoryForCurrentUser, URL(fileURLWithPath: "/Applications"),
                            URL(fileURLWithPath: "/Users/Shared"), URL(fileURLWithPath: "/Library")]
        case .custom(let urls): return urls
        }
    }

    /// Mach-O, fat binaries and scripts are worth reading; media and documents aren't.
    static func isCandidate(_ header: Data, ext: String) -> Bool {
        if header.count >= 4 {
            let magic = header.prefix(4).withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
            if [0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xbebafeca].contains(magic) { return true }
        }
        if header.starts(with: [0x23, 0x21]) { return true } // "#!"
        return ["sh", "command", "py", "js", "scpt", "applescript", "dylib", "so", "pl", "rb"].contains(ext.lowercased())
    }

    /// Calls `visit` for every candidate file under the roots. Return false from `shouldContinue` to stop.
    static func enumerate(_ roots: [URL], shouldContinue: () -> Bool, visit: (URL) -> Void) {
        let fm = FileManager.default
        var seen = Set<String>()
        func consider(_ url: URL) {
            guard seen.insert(url.path).inserted,
                  let handle = try? FileHandle(forReadingFrom: url) else { return }
            let header = (try? handle.read(upToCount: 4)) ?? Data()
            try? handle.close()
            if isCandidate(header, ext: url.pathExtension) { visit(url) }
        }
        for root in roots {
            guard shouldContinue() else { return }
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: root.path, isDirectory: &isDir) else { continue }
            if !isDir.boolValue { consider(root); continue }
            let keys: [URLResourceKey] = [.isRegularFileKey, .fileSizeKey, .isSymbolicLinkKey]
            guard let walker = fm.enumerator(at: root, includingPropertiesForKeys: keys, options: [], errorHandler: { _, _ in true }) else { continue }
            for case let url as URL in walker {
                guard shouldContinue() else { return }
                // Bastion's own quarantine and very big folders of media aren't worth it.
                if url.path.contains("/Bastion/Quarantine") || url.lastPathComponent == "Photos Library.photoslibrary" {
                    walker.skipDescendants(); continue
                }
                guard let v = try? url.resourceValues(forKeys: Set(keys)), v.isRegularFile == true, v.isSymbolicLink != true,
                      (v.fileSize ?? 0) > 0, (v.fileSize ?? 0) <= maxSize else { continue }
                consider(url)
            }
        }
    }

    static func scan(_ url: URL, rules: Yara.RuleSet) -> [Detection] {
        guard let data = try? Data(contentsOf: url, options: .mappedIfSafe) else { return [] }
        return Yara.match(data, ruleSet: rules).map {
            Detection(url: url, rule: $0.name, detail: $0.description ?? $0.name)
        }
    }
}

// MARK: - Quarantine

struct QuarantinedItem: Codable, Identifiable, Hashable {
    var id = UUID()
    let originalPath: String
    let storedPath: String
    let rule: String
    let date: Date
}

enum Quarantine {
    static var folder: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        let url = base.appendingPathComponent("Bastion/Quarantine", isDirectory: true)
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private static var index: URL { folder.appendingPathComponent("index.json") }

    static func list() -> [QuarantinedItem] {
        guard let data = try? Data(contentsOf: index) else { return [] }
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        return (try? d.decode([QuarantinedItem].self, from: data)) ?? []
    }

    private static func save(_ items: [QuarantinedItem]) {
        let e = JSONEncoder()
        e.dateEncodingStrategy = .iso8601
        if let data = try? e.encode(items) { try? data.write(to: index, options: .atomic) }
    }

    /// The thing to isolate: the whole .app when the file is inside one.
    static func target(for url: URL) -> URL {
        var current = url
        while current.path != "/" {
            if current.pathExtension == "app" { return current }
            current.deleteLastPathComponent()
        }
        return url
    }

    /// Moves the item into Bastion's quarantine folder and makes it non-executable.
    static func isolate(_ url: URL, rule: String) throws -> QuarantinedItem {
        let target = target(for: url)
        let box = folder.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: box, withIntermediateDirectories: true)
        let stored = box.appendingPathComponent(target.lastPathComponent)
        try FileManager.default.moveItem(at: target, to: stored)
        if (try? stored.resourceValues(forKeys: [.isDirectoryKey]))?.isDirectory != true {
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: stored.path)
        }
        let item = QuarantinedItem(originalPath: target.path, storedPath: stored.path, rule: rule, date: Date())
        save(list() + [item])
        return item
    }

    static func restore(_ item: QuarantinedItem) throws {
        let destination = URL(fileURLWithPath: item.originalPath)
        try FileManager.default.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.moveItem(at: URL(fileURLWithPath: item.storedPath), to: destination)
        try? FileManager.default.removeItem(at: URL(fileURLWithPath: item.storedPath).deletingLastPathComponent())
        save(list().filter { $0.id != item.id })
    }

    static func delete(_ item: QuarantinedItem) throws {
        try FileManager.default.removeItem(at: URL(fileURLWithPath: item.storedPath).deletingLastPathComponent())
        save(list().filter { $0.id != item.id })
    }
}
