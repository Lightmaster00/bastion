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

    private init() {
        let d = UserDefaults.standard
        monitorLaunchItems = d.object(forKey: "monitorLaunchItems") as? Bool ?? true
        networkAlerts = d.object(forKey: "networkAlerts") as? Bool ?? true
        autoCheckUpdates = d.object(forKey: "autoCheckUpdates") as? Bool ?? true
    }
}
