import Foundation

/// Something set up to run or load by itself: where malware likes to hide.
struct PersistentItem: Identifiable, Hashable {
    enum Kind: String, CaseIterable {
        case launchAgent, launchDaemon, loginItem, browserExtension, systemExtension, cronJob, profile
    }

    let kind: Kind
    let name: String
    /// Plist, extension folder or other place it's declared.
    let location: String?
    /// The program it runs, when there is one.
    let program: String?
    var signature: SignatureInfo?
    var id: String { "\(kind.rawValue)|\(location ?? "")|\(name)" }

    /// Unsigned or ad-hoc programs started by launch items deserve a look.
    var isSuspicious: Bool {
        guard let signature, program != nil else { return false }
        return !signature.isTrusted
    }
}

enum PersistenceScanner {
    static func launchItems() -> [PersistentItem] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let sources: [(String, PersistentItem.Kind)] = [
            (home + "/Library/LaunchAgents", .launchAgent),
            ("/Library/LaunchAgents", .launchAgent),
            ("/Library/LaunchDaemons", .launchDaemon),
        ]
        var result: [PersistentItem] = []
        for (folder, kind) in sources {
            let files = (try? FileManager.default.contentsOfDirectory(atPath: folder)) ?? []
            for file in files where file.hasSuffix(".plist") {
                let path = folder + "/" + file
                guard let parsed = parseLaunchPlist(path) else { continue }
                result.append(PersistentItem(kind: kind, name: parsed.label, location: path, program: parsed.program, signature: nil))
            }
        }
        return result
    }

    static func parseLaunchPlist(_ path: String) -> (label: String, program: String?)? {
        guard let data = FileManager.default.contents(atPath: path),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else { return nil }
        let label = plist["Label"] as? String ?? (path as NSString).lastPathComponent
        var program = plist["Program"] as? String ?? (plist["ProgramArguments"] as? [String])?.first
        // Interpreters: the script is the interesting part.
        if let p = program, ["/bin/sh", "/bin/bash", "/bin/zsh", "/usr/bin/python3", "/usr/bin/osascript"].contains(p),
           let args = plist["ProgramArguments"] as? [String], args.count > 1, args[1].hasPrefix("/") {
            program = args[1]
        }
        return (label, program)
    }

    /// Chrome-family extensions (Chrome, Brave, Edge, Arc, Vivaldi) and Firefox add-ons.
    static func browserExtensions() -> [PersistentItem] {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let fm = FileManager.default
        var result: [PersistentItem] = []
        let chromium = ["Google/Chrome", "BraveSoftware/Brave-Browser", "Microsoft Edge", "Arc/User Data", "Vivaldi"]
        for base in chromium {
            let root = home.appendingPathComponent("Library/Application Support/\(base)")
            for profile in (try? fm.contentsOfDirectory(atPath: root.path)) ?? [] {
                let extDir = root.appendingPathComponent(profile).appendingPathComponent("Extensions")
                for extID in (try? fm.contentsOfDirectory(atPath: extDir.path)) ?? [] where extID.count == 32 {
                    let idDir = extDir.appendingPathComponent(extID)
                    guard let version = (try? fm.contentsOfDirectory(atPath: idDir.path))?.sorted().last else { continue }
                    let manifest = idDir.appendingPathComponent(version).appendingPathComponent("manifest.json")
                    let name = manifestName(manifest) ?? extID
                    let browser = base.components(separatedBy: "/").first ?? base
                    result.append(PersistentItem(kind: .browserExtension, name: "\(name) (\(browser))", location: idDir.path, program: nil, signature: nil))
                }
            }
        }
        let firefox = home.appendingPathComponent("Library/Application Support/Firefox/Profiles")
        for profile in (try? fm.contentsOfDirectory(atPath: firefox.path)) ?? [] {
            let file = firefox.appendingPathComponent(profile).appendingPathComponent("extensions.json")
            guard let data = try? Data(contentsOf: file),
                  let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let addons = json["addons"] as? [[String: Any]] else { continue }
            for addon in addons where (addon["location"] as? String) == "app-profile" {
                let name = (addon["defaultLocale"] as? [String: Any])?["name"] as? String ?? addon["id"] as? String ?? "?"
                result.append(PersistentItem(kind: .browserExtension, name: "\(name) (Firefox)", location: file.path, program: nil, signature: nil))
            }
        }
        return result
    }

    static func manifestName(_ url: URL) -> String? {
        guard let data = try? Data(contentsOf: url),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let name = json["name"] as? String else { return nil }
        // "__MSG_appName__" names are localized: look in _locales/en.
        if name.hasPrefix("__MSG_"), name.hasSuffix("__") {
            let key = String(name.dropFirst(6).dropLast(2))
            for locale in ["en", "en_US", "fr"] {
                let messages = url.deletingLastPathComponent().appendingPathComponent("_locales/\(locale)/messages.json")
                if let d = try? Data(contentsOf: messages),
                   let m = try? JSONSerialization.jsonObject(with: d) as? [String: Any] {
                    let entry = m.first { $0.key.lowercased() == key.lowercased() }?.value as? [String: Any]
                    if let message = entry?["message"] as? String { return message }
                }
            }
        }
        return name
    }

    /// `systemextensionsctl list` lines: "*  *  TEAMID  com.vendor.ext (1.0/1)  Name  [activated enabled]"
    static func parseSystemExtensions(_ text: String) -> [PersistentItem] {
        text.split(separator: "\n").compactMap { line in
            guard line.contains("[activated") || line.contains("[enabled") else { return nil }
            let columns = line.split(separator: "\t").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty && $0 != "*" }
            guard columns.count >= 3 else { return nil }
            let bundle = columns[1].components(separatedBy: " ").first ?? columns[1]
            let name = columns.count >= 4 ? columns[2] : bundle
            return PersistentItem(kind: .systemExtension, name: "\(name) — \(bundle)", location: columns[0], program: nil, signature: nil)
        }
    }

    static func systemExtensions() -> [PersistentItem] {
        parseSystemExtensions(Shell.run("/usr/bin/systemextensionsctl", ["list"]) ?? "")
    }

    static func cronJobs() -> [PersistentItem] {
        let text = Shell.run("/usr/bin/crontab", ["-l"]) ?? ""
        return text.split(separator: "\n")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
            .map { PersistentItem(kind: .cronJob, name: $0, location: "crontab", program: nil, signature: nil) }
    }

    /// Configuration profiles of this user ("profiles list" shows only the identifiers without admin).
    static func profiles() -> [PersistentItem] {
        let text = Shell.run("/usr/bin/profiles", ["list"]) ?? ""
        return text.split(separator: "\n").compactMap { line in
            guard let range = line.range(of: "profileIdentifier:") else { return nil }
            let id = line[range.upperBound...].trimmingCharacters(in: .whitespaces)
            return PersistentItem(kind: .profile, name: id, location: nil, program: nil, signature: nil)
        }
    }

    /// Everything, with the programs' signatures checked.
    static func all() -> [PersistentItem] {
        var items = launchItems() + browserExtensions() + systemExtensions() + cronJobs() + profiles()
        for i in items.indices {
            if let program = items[i].program, FileManager.default.fileExists(atPath: program) {
                items[i].signature = CodeSign.info(URL(fileURLWithPath: program))
            }
        }
        return items
    }
}

// MARK: - Network

struct Connection: Identifiable, Hashable {
    let process: String
    let pid: Int32
    let local: String
    let remote: String
    let proto: String
    let state: String
    var id: String { "\(pid)|\(proto)|\(local)|\(remote)" }

    var remoteHost: String {
        guard let colon = remote.lastIndex(of: ":") else { return remote }
        return String(remote[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
    }

    var remotePort: String {
        guard let colon = remote.lastIndex(of: ":") else { return "" }
        return String(remote[remote.index(after: colon)...])
    }
}

enum NetworkScanner {
    /// Parses `lsof -i -n -P` (only this user's processes are visible without admin).
    static func parse(_ text: String) -> [Connection] {
        text.split(separator: "\n").dropFirst().compactMap { line in
            let cols = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard cols.count >= 9, let pid = Int32(cols[1]) else { return nil }
            let proto = cols[7]
            let name = cols[8]
            let state = cols.count > 9 ? cols[9].trimmingCharacters(in: CharacterSet(charactersIn: "()")) : ""
            guard let arrow = name.range(of: "->") else { return nil }   // listening sockets aren't connections
            return Connection(process: cols[0].replacingOccurrences(of: "\\x20", with: " "), pid: pid,
                              local: String(name[..<arrow.lowerBound]), remote: String(name[arrow.upperBound...]),
                              proto: proto, state: state)
        }
    }

    static func connections() -> [Connection] {
        parse(Shell.run("/usr/sbin/lsof", ["-i", "-n", "-P"]) ?? "")
    }

    /// Path of a running process.
    static func path(of pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: 4096)
        let n = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        return n > 0 ? String(cString: buffer) : nil
    }
}
