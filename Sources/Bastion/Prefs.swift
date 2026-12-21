import Foundation

enum PrefKey {
    static let skippedVersion = "skippedVersion"
}

@MainActor
final class Prefs: ObservableObject {
    static let shared = Prefs()
    private let d = UserDefaults.standard

    /// Alert when something registers to start by itself.
    @Published var monitorLaunchItems: Bool { didSet { d.set(monitorLaunchItems, forKey: "monitorLaunchItems") } }
    /// Alert when an unsigned program connects to the internet.
    @Published var networkAlerts: Bool { didSet { d.set(networkAlerts, forKey: "networkAlerts") } }
    @Published var autoCheckUpdates: Bool { didSet { d.set(autoCheckUpdates, forKey: "autoCheckUpdates") } }
    /// A scan that runs by itself: off, every day or every Monday, at `scheduledHour`.
    @Published var scheduledScan: ScanSchedule { didSet { d.set(scheduledScan.rawValue, forKey: "scheduledScan") } }
    @Published var scheduledHour: Int { didSet { d.set(scheduledHour, forKey: "scheduledHour") } }
    /// The scheduled scan is a full scan (else quick).
    @Published var scheduledFull: Bool { didSet { d.set(scheduledFull, forKey: "scheduledFull") } }

    private init() {
        let d = UserDefaults.standard
        monitorLaunchItems = d.object(forKey: "monitorLaunchItems") as? Bool ?? true
        networkAlerts = d.object(forKey: "networkAlerts") as? Bool ?? true
        autoCheckUpdates = d.object(forKey: "autoCheckUpdates") as? Bool ?? true
        scheduledScan = ScanSchedule(rawValue: d.string(forKey: "scheduledScan") ?? "") ?? .off
        scheduledHour = d.object(forKey: "scheduledHour") as? Int ?? 12
        scheduledFull = d.object(forKey: "scheduledFull") as? Bool ?? false
    }
}
