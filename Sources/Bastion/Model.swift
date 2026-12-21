import AppKit
import Combine
import SwiftUI
import UserNotifications

/// Something Bastion wants you to decide about.
struct ThreatAlert: Identifiable, Hashable {
    enum Kind: Hashable { case newLaunchItem, detection, unsignedConnection }
    let id = UUID()
    let kind: Kind
    let title: String
    let detail: String
    let path: String?
    let date = Date()
}

@MainActor
final class BastionModel: ObservableObject {
    // Scan
    @Published var scanning = false
    @Published var scanned = 0
    @Published var currentFile = ""
    @Published var detections: [Detection] = []
    @Published var lastScan: Date? = UserDefaults.standard.object(forKey: "lastScan") as? Date
    @Published var rulesInfo = ""

    // Other screens
    @Published var persistence: [PersistentItem] = []
    @Published var connections: [Connection] = []
    @Published var connectionSignatures: [Int32: SignatureInfo] = [:]
    @Published var checks: [SecurityCheck] = []
    @Published var quarantined: [QuarantinedItem] = Quarantine.list()
    @Published var alerts: [ThreatAlert] = []
    @Published var verdicts: [String: String] = [:]

    private let prefs = Prefs.shared
    private var watchers: [DispatchSourceFileSystemObject] = []
    private var knownLaunchItems = Set<String>()
    private var knownConnectors = Set<String>()
    private var networkTimer: Timer?
    private var scheduleTimer: Timer?
    private var alertPanel: AlertPanelController?

    init() {
        alertPanel = AlertPanelController(model: self)
        startMonitoring()
        scheduleTimer = Timer.scheduledTimer(withTimeInterval: 10 * 60, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.runScheduledScan() }
        }
        prefs.$networkAlerts.sink { [weak self] _ in DispatchQueue.main.async { self?.startNetworkWatch() } }.store(in: &bag)
        if Bundle.main.bundleURL.pathExtension == "app" {
            UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        }
    }

    private var bag = Set<AnyCancellable>()

    // MARK: Malware scan

    func scan(_ scope: ScanScope) {
        guard !scanning else { return }
        scanning = true
        scanned = 0
        detections = []
        Task.detached(priority: .userInitiated) { [weak self] in
            let loaded = RuleLoader.load()
            let info = S.rulesInfo(loaded.set.rules.filter { !$0.isPrivate }.count, loaded.set.skipped.count, loaded.version ?? "—")
            await MainActor.run { self?.rulesInfo = info }
            let roots = FileScanner.roots(for: scope)
            var count = 0
            var found: [Detection] = []
            FileScanner.enumerate(roots, shouldContinue: {
                // Reading a flag set on the main actor from a background task: a plain atomic read is enough here.
                !(self?.stopFlag ?? true)
            }) { url in
                count += 1
                let hits = FileScanner.scan(url, rules: loaded.set)
                found += hits
                if count % 25 == 0 || !hits.isEmpty {
                    let c = count, f = found, path = url.path
                    DispatchQueue.main.async {
                        self?.scanned = c
                        self?.currentFile = path
                        self?.detections = f
                    }
                }
            }
            let finalCount = count, finalFound = found
            await MainActor.run {
                guard let self else { return }
                self.scanned = finalCount
                self.detections = finalFound
                self.scanning = false
                self.currentFile = ""
                self.lastScan = Date()
                UserDefaults.standard.set(self.lastScan, forKey: "lastScan")
                if !finalFound.isEmpty {
                    self.notify(S.threatsFound(finalFound.count), finalFound.map(\.detail).joined(separator: ", "))
                }
            }
        }
    }

    /// The scan of the schedule, when its time has come (a Mac asleep then catches up). Detections are notified as usual.
    func runScheduledScan() {
        guard !scanning, prefs.scheduledScan.isDue(lastScan: lastScan, now: Date(), hour: prefs.scheduledHour) else { return }
        scan(prefs.scheduledFull ? .full : .quick)
    }

    nonisolated(unsafe) private var _stop = false
    nonisolated var stopFlag: Bool { _stop }

    func stopScan() { _stop = true; DispatchQueue.main.asyncAfter(deadline: .now() + 1) { [weak self] in self?._stop = false } }

    func quarantine(_ detection: Detection) {
        do {
            _ = try Quarantine.isolate(detection.url, rule: detection.rule)
            detections.removeAll { Quarantine.target(for: $0.url) == Quarantine.target(for: detection.url) }
            quarantined = Quarantine.list()
        } catch {
            showError(S.quarantineFailed, error)
        }
    }

    func restore(_ item: QuarantinedItem) {
        do { try Quarantine.restore(item) } catch { showError(S.restoreFailed, error) }
        quarantined = Quarantine.list()
    }

    func deleteForever(_ item: QuarantinedItem) {
        do { try Quarantine.delete(item) } catch { showError(S.deleteFailed, error) }
        quarantined = Quarantine.list()
    }

    // MARK: Other screens

    func loadPersistence() async {
        persistence = await Task.detached(priority: .userInitiated) { PersistenceScanner.all() }.value
    }

    func loadConnections() async {
        let list = await Task.detached { NetworkScanner.connections() }.value
        connections = list
        let pids = Set(list.map(\.pid)).filter { connectionSignatures[$0] == nil }
        let sigs = await Task.detached { () -> [Int32: SignatureInfo] in
            var out: [Int32: SignatureInfo] = [:]
            for pid in pids { if let p = NetworkScanner.path(of: pid) { out[pid] = CodeSign.info(URL(fileURLWithPath: p)) } }
            return out
        }.value
        connectionSignatures.merge(sigs) { $1 }
    }

    func loadChecks() async {
        checks = await Task.detached { SecurityChecks.run() }.value
    }

    func lookup(path: String) {
        verdicts[path] = S.vtChecking
        Task {
            let hash = await Task.detached { CodeSign.sha256(URL(fileURLWithPath: path)) }.value
            guard let hash else { verdicts[path] = S.vtNotFound; return }
            do {
                let v = try await VirusTotal.lookup(sha256: hash)
                verdicts[path] = S.vtResult(v.malicious, v.total)
            } catch {
                verdicts[path] = error.localizedDescription
            }
        }
    }

    // MARK: Live protection

    /// Watches the folders where programs register to start by themselves.
    func startMonitoring() {
        watchers.forEach { $0.cancel() }
        watchers = []
        guard prefs.monitorLaunchItems else { return }
        knownLaunchItems = Set(PersistenceScanner.launchItems().compactMap(\.location))
        let folders = [FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents").path,
                       "/Library/LaunchAgents", "/Library/LaunchDaemons"]
        for folder in folders {
            try? FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
            let fd = open(folder, O_EVTONLY)
            guard fd >= 0 else { continue }
            let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd, eventMask: [.write, .rename, .link], queue: .main)
            source.setEventHandler { [weak self] in
                MainActor.assumeIsolated { self?.launchFolderChanged() }
            }
            source.setCancelHandler { close(fd) }
            source.resume()
            watchers.append(source)
        }
        startNetworkWatch()
    }

    private func launchFolderChanged() {
        // Give the installer a moment to finish writing the plist.
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.8) { [weak self] in
            guard let self else { return }
            let items = PersistenceScanner.launchItems()
            for item in items {
                guard let path = item.location, !self.knownLaunchItems.contains(path) else { continue }
                self.knownLaunchItems.insert(path)
                let sig = item.program.map { CodeSign.info(URL(fileURLWithPath: $0)) }
                let who = sig.map(self.describe) ?? S.unknownProgram
                let alert = ThreatAlert(kind: .newLaunchItem, title: S.newLaunchItem(item.name),
                                  detail: "\(item.program ?? path)\n\(who)", path: path)
                self.alerts.insert(alert, at: 0)
                self.alertPanel?.show(alert)
                self.notify(alert.title, who)
            }
            self.knownLaunchItems = self.knownLaunchItems.intersection(items.compactMap(\.location))
        }
    }

    private func startNetworkWatch() {
        networkTimer?.invalidate()
        networkTimer = nil
        guard prefs.networkAlerts else { return }
        networkTimer = Timer.scheduledTimer(withTimeInterval: 15, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.checkNetwork() }
        }
    }

    private func checkNetwork() {
        Task {
            let list = await Task.detached { NetworkScanner.connections() }.value
            for connection in list {
                guard let path = NetworkScanner.path(of: connection.pid), !knownConnectors.contains(path) else { continue }
                knownConnectors.insert(path)
                let sig = CodeSign.info(URL(fileURLWithPath: path))
                guard !sig.isTrusted else { continue }
                let alert = ThreatAlert(kind: .unsignedConnection, title: S.unsignedConnects(connection.process),
                                  detail: "\(path)\n→ \(connection.remote)", path: path)
                alerts.insert(alert, at: 0)
                notify(alert.title, alert.detail)
            }
        }
    }

    func describe(_ sig: SignatureInfo) -> String {
        switch sig.status {
        case .apple: return S.sigApple
        case .developerID: return S.sigDeveloper(sig.signer ?? sig.teamID ?? "?")
        case .appStore: return S.sigAppStore
        case .adHoc: return S.sigAdHoc
        case .unsigned: return S.sigUnsigned
        case .invalid: return S.sigInvalid
        }
    }

    /// Removes a launch item: unloads it if it's yours, then moves the plist to the Trash.
    func removeLaunchItem(at path: String) {
        let url = URL(fileURLWithPath: path)
        if path.hasPrefix(NSHomeDirectory()), let parsed = PersistenceScanner.parseLaunchPlist(path) {
            _ = Shell.run("/bin/launchctl", ["bootout", "gui/\(getuid())/\(parsed.label)"])
        }
        NSWorkspace.shared.recycle([url]) { [weak self] _, error in
            DispatchQueue.main.async {
                if let error { showError(S.deleteFailed, error) }
                Task { await self?.loadPersistence() }
            }
        }
    }

    func dismiss(_ alert: ThreatAlert) { alerts.removeAll { $0.id == alert.id } }

    func notify(_ title: String, _ body: String) {
        guard Bundle.main.bundleURL.pathExtension == "app" else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil))
    }
}

/// The card shown when something registers to start by itself.
@MainActor
final class AlertPanelController {
    private var panel: FloatingPanel?
    private weak var model: BastionModel?

    init(model: BastionModel) {
        self.model = model
    }

    func show(_ alert: ThreatAlert) {
        panel?.orderOut(nil)
        guard let model else { return }
        let view = AlertCard(alert: alert, keep: { [weak self] in
            model.dismiss(alert)
            self?.close()
        }, remove: { [weak self] in
            if let path = alert.path { model.removeLaunchItem(at: path) }
            model.dismiss(alert)
            self?.close()
        }, check: {
            if let path = alert.path, let program = PersistenceScanner.parseLaunchPlist(path)?.program { model.lookup(path: program) }
        }, model: model)
        let host = FirstMouseHostingView(rootView: view)
        let size = host.fittingSize
        host.frame = CGRect(origin: .zero, size: size)
        let p = FloatingPanel(size: size)
        p.contentView = host
        let vf = NSScreen.underMouse.visibleFrame
        p.setFrameOrigin(CGPoint(x: vf.maxX - size.width - 6, y: vf.maxY - size.height - 6))
        p.orderFrontRegardless()
        panel = p
        NSSound(named: "Funk")?.play()
    }

    func close() {
        panel?.orderOut(nil)
        panel = nil
    }
}

struct AlertCard: View {
    let alert: ThreatAlert
    let keep: () -> Void
    let remove: () -> Void
    let check: () -> Void
    @ObservedObject var model: BastionModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(S.alertHeader, systemImage: "exclamationmark.shield.fill").foregroundStyle(.orange).font(.headline)
            Text(alert.title).font(.system(size: 14, weight: .semibold))
            Text(alert.detail).font(.system(size: 11.5, design: .monospaced)).foregroundStyle(.secondary).lineLimit(5)
                .textSelection(.enabled)
            if let program = alert.path.flatMap({ PersistenceScanner.parseLaunchPlist($0)?.program }), let verdict = model.verdicts[program] {
                Text("VirusTotal: \(verdict)").font(.caption)
            }
            HStack {
                Button(S.keep, action: keep)
                Button(S.vtCheck, action: check)
                Spacer()
                Button(S.remove, role: .destructive, action: remove).keyboardShortcut(.defaultAction)
            }
        }
        .padding(16)
        .frame(width: 380)
        .hudBackground(cornerRadius: 16)
        .padding(12)
    }
}
