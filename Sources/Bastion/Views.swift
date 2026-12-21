import AppKit
import SwiftUI

@main
struct BastionApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var model = BastionModel()
    @AppStorage("showMenuBar") private var showMenuBar = true

    var body: some Scene {
        Window("Bastion", id: "main") {
            MainView(model: model)
        }
        .commands {
            CommandGroup(after: .appInfo) {
                if Updater.isConfigured { Button(S.checkUpdates) { Updater.checkNow() } }
            }
        }

        MenuBarExtra(isInserted: $showMenuBar) {
            MenuBarView(model: model)
        } label: {
            Image(systemName: model.detections.isEmpty ? "shield.lefthalf.filled" : "exclamationmark.shield.fill")
        }
        .menuBarExtraStyle(.window)

        Settings { SettingsView(model: model) }
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        Updater.startAutomaticChecks()
    }

    // Protection keeps running from the menu bar when the window is closed.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

enum Screen: String, CaseIterable, Identifiable {
    case overview, scan, quarantine, startup, network, security
    var id: String { rawValue }

    var title: String {
        switch self {
        case .overview: return S.navOverview
        case .scan: return S.navScan
        case .quarantine: return S.navQuarantine
        case .startup: return S.navStartup
        case .network: return S.navNetwork
        case .security: return S.navSecurity
        }
    }

    var symbol: String {
        switch self {
        case .overview: return "shield.lefthalf.filled"
        case .scan: return "magnifyingglass"
        case .quarantine: return "archivebox"
        case .startup: return "power"
        case .network: return "network"
        case .security: return "checklist"
        }
    }
}

@MainActor
struct MainView: View {
    @ObservedObject var model: BastionModel
    @State private var screen: Screen? = .overview

    var body: some View {
        NavigationSplitView {
            List(Screen.allCases, selection: $screen) { s in
                Label(s.title, systemImage: s.symbol).tag(s)
            }
            .navigationSplitViewColumnWidth(min: 190, ideal: 210)
        } detail: {
            switch screen ?? .overview {
            case .overview: OverviewView(model: model, go: { screen = $0 })
            case .scan: ScanView(model: model)
            case .quarantine: QuarantineView(model: model)
            case .startup: StartupView(model: model)
            case .network: NetworkView(model: model)
            case .security: SecurityView(model: model)
            }
        }
        .frame(minWidth: 880, minHeight: 580)
    }
}

struct Header<Trailing: View>: View {
    let title: String
    let subtitle: String
    @ViewBuilder var trailing: Trailing

    var body: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.system(size: 26, weight: .bold))
                Text(subtitle).foregroundStyle(.secondary)
            }
            Spacer()
            trailing
        }
        .padding(.horizontal, 24).padding(.top, 20).padding(.bottom, 12)
    }
}

// MARK: - Overview

@MainActor
struct OverviewView: View {
    @ObservedObject var model: BastionModel
    @ObservedObject private var prefs = Prefs.shared
    let go: (Screen) -> Void

    var body: some View {
        ScrollView {
            VStack(spacing: 18) {
                let threats = model.detections.count
                VStack(spacing: 10) {
                    Image(systemName: threats == 0 ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                        .font(.system(size: 72)).foregroundStyle(threats == 0 ? Color.green : Color.red)
                    Text(threats == 0 ? S.statusSafe : S.threatsFound(threats)).font(.title.bold())
                    Text(model.lastScan.map { S.lastScan($0.formatted(date: .abbreviated, time: .shortened)) } ?? S.neverScanned)
                        .foregroundStyle(.secondary)
                    HStack {
                        Button { model.scan(.quick); go(.scan) } label: { Text(S.quickScan).frame(width: 130) }
                            .buttonStyle(.borderedProminent).controlSize(.large)
                        Button { model.scan(.full); go(.scan) } label: { Text(S.fullScan).frame(width: 130) }.controlSize(.large)
                    }
                    .disabled(model.scanning)
                }
                .padding(.top, 30)

                HStack(spacing: 12) {
                    tile(S.liveProtection, prefs.monitorLaunchItems ? S.on : S.off, "bolt.shield", ok: prefs.monitorLaunchItems) { go(.startup) }
                    tile(S.navNetwork, prefs.networkAlerts ? S.on : S.off, "network", ok: prefs.networkAlerts) { go(.network) }
                    tile(S.navQuarantine, "\(model.quarantined.count)", "archivebox", ok: true) { go(.quarantine) }
                    let warnings = model.checks.filter { $0.state == .warning }.count
                    tile(S.navSecurity, model.checks.isEmpty ? "…" : (warnings == 0 ? S.allGood : S.toReview(warnings)), "checklist",
                         ok: warnings == 0) { go(.security) }
                }

                if !model.alerts.isEmpty {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(S.recentAlerts).font(.headline)
                        ForEach(model.alerts.prefix(6)) { alert in
                            HStack(alignment: .top) {
                                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(.orange)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(alert.title).font(.callout.weight(.medium))
                                    Text(alert.detail).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                                }
                                Spacer()
                                Text(alert.date, style: .relative).font(.caption).foregroundStyle(.secondary)
                                Button { model.dismiss(alert) } label: { Image(systemName: "xmark") }.buttonStyle(.borderless)
                            }
                        }
                    }
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 12).fill(Color.primary.opacity(0.05)))
                }
            }
            .padding(24)
        }
        .task { if model.checks.isEmpty { await model.loadChecks() } }
    }

    private func tile(_ title: String, _ value: String, _ symbol: String, ok: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            VStack(alignment: .leading, spacing: 6) {
                Image(systemName: symbol).font(.title2).foregroundStyle(ok ? Color.accentColor : Color.orange)
                Text(title).font(.callout).foregroundStyle(.secondary)
                Text(value).font(.headline)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(14)
            .background(RoundedRectangle(cornerRadius: 12).fill(Color.primary.opacity(0.05)))
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Scan

@MainActor
struct ScanView: View {
    @ObservedObject var model: BastionModel

    var body: some View {
        VStack(spacing: 0) {
            Header(title: S.navScan, subtitle: S.scanSubtitle) {
                HStack {
                    if model.scanning {
                        Button(S.stop) { model.stopScan() }
                    } else {
                        Button(S.quickScan) { model.scan(.quick) }.buttonStyle(.borderedProminent)
                        Button(S.fullScan) { model.scan(.full) }
                        Button(S.scanFolder) { chooseFolder() }
                        Menu {
                            Button(S.reportPDF) { Task { await model.loadChecks(); model.exportReport(as: .pdf) } }
                            Button(S.reportJSON) { Task { await model.loadChecks(); model.exportReport(as: .json) } }
                        } label: { Label(S.reportExport, systemImage: "square.and.arrow.up") }
                        .fixedSize()
                        .disabled(model.lastScan == nil)
                    }
                }
            }
            if model.scanning {
                VStack(alignment: .leading, spacing: 6) {
                    ProgressView()
                        .progressViewStyle(.linear)
                    Text(S.filesChecked(model.scanned)).font(.callout)
                    Text(model.currentFile).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                .padding(.horizontal, 24).padding(.bottom, 10)
            } else if model.lastScan != nil {
                Text(S.filesChecked(model.scanned)).font(.callout).foregroundStyle(.secondary).padding(.bottom, 6)
            }
            List(model.detections) { d in
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "ladybug.fill").foregroundStyle(.red)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(d.detail).font(.headline)
                        Text(d.url.path).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        if let verdict = model.verdicts[d.url.path] { Text("VirusTotal: \(verdict)").font(.caption) }
                    }
                    Spacer()
                    Button(S.vtCheck) { model.lookup(path: d.url.path) }
                    Button(S.revealInFinder) { NSWorkspace.shared.activateFileViewerSelecting([d.url]) }
                    Button(S.quarantineAction) { model.quarantine(d) }.buttonStyle(.borderedProminent).tint(.red)
                }
                .padding(.vertical, 3)
            }
            .overlay {
                if model.detections.isEmpty && !model.scanning {
                    VStack(spacing: 8) {
                        Image(systemName: "checkmark.shield").font(.system(size: 40)).foregroundStyle(.green)
                        Text(model.lastScan == nil ? S.noScanYet : S.nothingFound).foregroundStyle(.secondary)
                    }
                }
            }
            Text(model.rulesInfo.isEmpty ? S.rulesHint : model.rulesInfo).font(.caption).foregroundStyle(.secondary).padding(8)
        }
    }

    private func chooseFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = true
        guard panel.runModal() == .OK else { return }
        model.scan(.custom(panel.urls))
    }
}

@MainActor
struct QuarantineView: View {
    @ObservedObject var model: BastionModel

    var body: some View {
        VStack(spacing: 0) {
            Header(title: S.navQuarantine, subtitle: S.quarantineSubtitle) { EmptyView() }
            List(model.quarantined) { item in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text((item.originalPath as NSString).lastPathComponent).font(.headline)
                        Text(item.originalPath).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                        Text("\(item.rule) · \(item.date.formatted(date: .abbreviated, time: .shortened))").font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button(S.restore) { model.restore(item) }
                    Button(S.deleteForever, role: .destructive) {
                        let alert = NSAlert()
                        alert.messageText = S.deleteForeverConfirm
                        alert.addButton(withTitle: S.deleteForever)
                        alert.addButton(withTitle: S.cancel)
                        if alert.runModal() == .alertFirstButtonReturn { model.deleteForever(item) }
                    }
                }
            }
            .overlay { if model.quarantined.isEmpty { Text(S.quarantineEmpty).foregroundStyle(.secondary) } }
        }
    }
}

// MARK: - Startup items

@MainActor
struct StartupView: View {
    @ObservedObject var model: BastionModel
    @ObservedObject private var prefs = Prefs.shared
    @State private var onlySuspicious = false

    var body: some View {
        VStack(spacing: 0) {
            Header(title: S.navStartup, subtitle: S.startupSubtitle) {
                HStack {
                    Toggle(S.onlySuspicious, isOn: $onlySuspicious).toggleStyle(.checkbox)
                    Button(S.refresh) { Task { await model.loadPersistence() } }
                }
            }
            Toggle(S.monitorToggle, isOn: $prefs.monitorLaunchItems)
                .onChange(of: prefs.monitorLaunchItems) { _, _ in model.startMonitoring() }
                .padding(.horizontal, 24).padding(.bottom, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
            List {
                ForEach(PersistentItem.Kind.allCases, id: \.self) { kind in
                    let items = model.persistence.filter { $0.kind == kind && (!onlySuspicious || $0.isSuspicious) }
                    if !items.isEmpty {
                        Section(kindTitle(kind)) {
                            ForEach(items) { item in row(item) }
                        }
                    }
                }
            }
        }
        .task { await model.loadPersistence() }
    }

    private func row(_ item: PersistentItem) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: item.isSuspicious ? "exclamationmark.triangle.fill" : "checkmark.seal")
                .foregroundStyle(item.isSuspicious ? Color.orange : Color.secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text(item.name).lineLimit(1)
                if let program = item.program {
                    Text(program).font(.caption.monospaced()).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                if let sig = item.signature { Text(model.describe(sig)).font(.caption).foregroundStyle(item.isSuspicious ? Color.orange : Color.secondary) }
                if let program = item.program, let verdict = model.verdicts[program] { Text("VirusTotal: \(verdict)").font(.caption) }
            }
            Spacer()
            if let program = item.program {
                Button(S.vtCheck) { model.lookup(path: program) }
            }
            if let location = item.location, location.hasPrefix("/") {
                Button { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: location)]) } label: { Image(systemName: "magnifyingglass") }
                    .buttonStyle(.borderless).help(S.revealInFinder)
                if item.kind == .launchAgent || item.kind == .launchDaemon {
                    Button(S.remove, role: .destructive) { model.removeLaunchItem(at: location) }
                }
            }
        }
    }

    private func kindTitle(_ k: PersistentItem.Kind) -> String {
        switch k {
        case .launchAgent: return S.kLaunchAgents
        case .launchDaemon: return S.kLaunchDaemons
        case .loginItem: return S.kLoginItems
        case .browserExtension: return S.kBrowserExtensions
        case .systemExtension: return S.kSystemExtensions
        case .cronJob: return S.kCron
        case .profile: return S.kProfiles
        }
    }
}

// MARK: - Network

@MainActor
struct NetworkView: View {
    @ObservedObject var model: BastionModel
    @ObservedObject private var prefs = Prefs.shared

    var body: some View {
        VStack(spacing: 0) {
            Header(title: S.navNetwork, subtitle: S.networkSubtitle) {
                Button(S.refresh) { Task { await model.loadConnections() } }
            }
            Toggle(S.networkToggle, isOn: $prefs.networkAlerts)
                .padding(.horizontal, 24).padding(.bottom, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
            let groups = Dictionary(grouping: model.connections, by: \.pid)
            List(groups.keys.sorted { (groups[$0]?.first?.process ?? "") < (groups[$1]?.first?.process ?? "") }, id: \.self) { pid in
                let list = groups[pid] ?? []
                let sig = model.connectionSignatures[pid]
                DisclosureGroup {
                    ForEach(list) { c in
                        HStack {
                            Text(c.remoteHost).font(.callout.monospaced())
                            Text(":\(c.remotePort)").font(.callout.monospaced()).foregroundStyle(.secondary)
                            Spacer()
                            Text(c.proto + (c.state.isEmpty ? "" : " · " + c.state)).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                } label: {
                    HStack {
                        if let app = NSRunningApplication(processIdentifier: pid), let icon = app.icon {
                            Image(nsImage: icon).resizable().frame(width: 18, height: 18)
                        } else {
                            Image(systemName: "terminal").frame(width: 18)
                        }
                        Text(list.first?.process ?? "?").font(.headline)
                        Text(S.connectionsCount(list.count)).foregroundStyle(.secondary)
                        Spacer()
                        if let sig { Text(model.describe(sig)).font(.caption).foregroundStyle(sig.isTrusted ? Color.secondary : Color.orange) }
                    }
                }
            }
            Text(S.networkHint).font(.caption).foregroundStyle(.secondary).padding(8)
        }
        .task { await model.loadConnections() }
    }
}

// MARK: - Security check

@MainActor
struct SecurityView: View {
    @ObservedObject var model: BastionModel

    var body: some View {
        VStack(spacing: 0) {
            Header(title: S.navSecurity, subtitle: S.securitySubtitle) {
                Button(S.refresh) { Task { await model.loadChecks() } }
            }
            List(model.checks) { check in
                HStack(spacing: 12) {
                    Image(systemName: check.state == .ok ? "checkmark.circle.fill" : check.state == .warning ? "exclamationmark.triangle.fill" : "questionmark.circle")
                        .font(.title2)
                        .foregroundStyle(check.state == .ok ? Color.green : check.state == .warning ? Color.orange : Color.secondary)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(check.title).font(.headline)
                        Text(check.detail).foregroundStyle(.secondary)
                    }
                    Spacer()
                    if check.state == .warning, let fix = check.fixURL, let url = URL(string: fix) {
                        Button(S.fix) { NSWorkspace.shared.open(url) }
                    }
                }
                .padding(.vertical, 4)
            }
        }
        .task { await model.loadChecks() }
    }
}

// MARK: - Menu bar & settings

@MainActor
struct MenuBarView: View {
    @ObservedObject var model: BastionModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Image(systemName: model.detections.isEmpty ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                    .font(.system(size: 28)).foregroundStyle(model.detections.isEmpty ? Color.green : Color.red)
                VStack(alignment: .leading) {
                    Text(model.detections.isEmpty ? S.statusSafe : S.threatsFound(model.detections.count)).font(.headline)
                    Text(model.lastScan.map { S.lastScan($0.formatted(date: .abbreviated, time: .shortened)) } ?? S.neverScanned)
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            if model.scanning {
                ProgressView().progressViewStyle(.linear)
                Text(S.filesChecked(model.scanned)).font(.caption)
            } else {
                Button(S.quickScan) { model.scan(.quick) }.buttonStyle(.borderedProminent)
            }
            if let alert = model.alerts.first {
                Divider()
                Label(alert.title, systemImage: "exclamationmark.triangle.fill").font(.caption).foregroundStyle(.orange).lineLimit(2)
            }
            Divider()
            HStack {
                Button(S.openBastion) { NSApp.activate(ignoringOtherApps: true); openWindow(id: "main") }
                Spacer()
                Button(S.quit) { NSApp.terminate(nil) }
            }
        }
        .padding(14)
        .frame(width: 300)
    }
}

@MainActor
struct SettingsView: View {
    @ObservedObject var model: BastionModel
    @ObservedObject private var prefs = Prefs.shared
    @AppStorage("showMenuBar") private var showMenuBar = true
    @State private var launchAtLogin = LoginItem.isEnabled
    @State private var apiKey = Keychain.read("virustotal") ?? ""

    var body: some View {
        Form {
            Toggle(S.launchAtLogin, isOn: $launchAtLogin).onChange(of: launchAtLogin) { _, on in LoginItem.set(on) }
            Toggle(S.showMenuBar, isOn: $showMenuBar)
            Toggle(S.monitorToggle, isOn: $prefs.monitorLaunchItems).onChange(of: prefs.monitorLaunchItems) { _, _ in model.startMonitoring() }
            Toggle(S.networkToggle, isOn: $prefs.networkAlerts)
            Section(S.scheduleHeader) {
                Picker(S.scheduleHeader, selection: $prefs.scheduledScan) {
                    Text(S.scheduleOff).tag(ScanSchedule.off)
                    Text(S.scheduleDaily).tag(ScanSchedule.daily)
                    Text(S.scheduleWeekly).tag(ScanSchedule.weekly)
                }
                .labelsHidden()
                if prefs.scheduledScan != .off {
                    Picker(S.scheduleHour, selection: $prefs.scheduledHour) {
                        ForEach(0..<24, id: \.self) { h in Text(String(format: "%02d:00", h)).tag(h) }
                    }
                    Toggle(S.scheduleFull, isOn: $prefs.scheduledFull)
                }
                Text(S.scheduleNote).font(.callout).foregroundStyle(.secondary)
            }
            Section("VirusTotal") {
                SecureField(S.vtKey, text: $apiKey).onSubmit { Keychain.write("virustotal", apiKey) }
                HStack {
                    Button(S.save) { Keychain.write("virustotal", apiKey) }
                    Link(S.vtGetKey, destination: URL(string: "https://www.virustotal.com/gui/join-us")!)
                }
                Text(S.vtExplain).font(.callout).foregroundStyle(.secondary)
            }
            Section {
                Button(S.fullDiskAccess) {
                    if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") { NSWorkspace.shared.open(url) }
                }
                Text(S.fullDiskHint).font(.callout).foregroundStyle(.secondary)
                if Updater.isConfigured { Toggle(S.autoUpdates, isOn: $prefs.autoCheckUpdates) }
                LabeledContent(S.version, value: Updater.currentVersion)
                Link(S.sourceCode, destination: URL(string: "https://github.com/Lightmaster00/bastion")!)
            }
        }
        .formStyle(.grouped)
        .frame(width: 500, height: 520)
    }
}
