import AppKit
import CoreText
import UniformTypeIdentifiers

/// When a scan runs by itself.
enum ScanSchedule: String, CaseIterable, Identifiable {
    case off, daily, weekly
    var id: String { rawValue }

    /// Due when the latest slot (today's hour, or that hour on Monday for weekly) has passed since the last scan.
    func isDue(lastScan: Date?, now: Date, hour: Int, calendar: Calendar = .current) -> Bool {
        guard self != .off else { return false }
        // Searching back from just after now counts a slot that is exactly now.
        var c = DateComponents()
        c.hour = hour
        c.minute = 0
        if self == .weekly { c.weekday = 2 }
        guard let slot = calendar.nextDate(after: now.addingTimeInterval(1), matching: c, matchingPolicy: .nextTime, direction: .backward) else { return false }
        return (lastScan ?? .distantPast) < slot
    }
}

/// Everything a scan found, to keep or send to someone who helps you: JSON for tools, PDF for people.
struct ScanReport: Codable, Equatable {
    struct Finding: Codable, Equatable {
        let path: String
        let rule: String
        let detail: String
        let sha256: String?
    }
    struct Check: Codable, Equatable {
        let title: String
        let state: String
        let detail: String
    }
    struct Isolated: Codable, Equatable {
        let originalPath: String
        let rule: String
        let date: Date
    }

    var app = "Bastion"
    var version: String
    var date: Date
    var mac: String
    var macOS: String
    var lastScan: Date?
    var filesChecked: Int
    var rules: String
    var findings: [Finding]
    var checks: [Check]
    var quarantine: [Isolated]

    func json() throws -> Data {
        let e = JSONEncoder()
        e.outputFormatting = [.prettyPrinted, .sortedKeys]
        e.dateEncodingStrategy = .iso8601
        return try e.encode(self)
    }

    /// The report as lines of text, in the user's language: the PDF prints them.
    var lines: [(text: String, bold: Bool)] {
        func day(_ d: Date) -> String { d.formatted(date: .long, time: .shortened) }
        var out: [(text: String, bold: Bool)] = [
            (S.reportTitle, true),
            ("\(day(date)) · \(mac) · macOS \(macOS) · Bastion \(version)", false),
            ("", false),
            (S.navScan, true),
            (lastScan.map { S.reportLastScan(day($0)) } ?? S.reportNoScan, false),
            (S.filesChecked(filesChecked), false),
            (rules, false),
            ("", false),
            (S.reportFindings(findings.count), true),
        ]
        for f in findings {
            out.append(("• \(f.detail) — \(f.rule)", false))
            out.append(("   \(f.path)", false))
            if let sha = f.sha256 { out.append(("   SHA-256 \(sha)", false)) }
        }
        if !checks.isEmpty {
            out.append(("", false))
            out.append((S.reportChecks, true))
            for c in checks { out.append(("\(c.state == "ok" ? "✓" : c.state == "warning" ? "⚠︎" : "?") \(c.title) — \(c.detail)", false)) }
        }
        if !quarantine.isEmpty {
            out.append(("", false))
            out.append((S.reportQuarantine, true))
            for q in quarantine { out.append(("• \(q.originalPath) — \(q.rule) (\(day(q.date)))", false)) }
        }
        return out
    }

    /// A4 pages of text, as many as needed.
    func pdf() -> Data {
        let page = CGRect(x: 0, y: 0, width: 595, height: 842)
        let text = NSMutableAttributedString()
        for line in lines {
            let font = NSFont.systemFont(ofSize: line.bold ? 14 : 10, weight: line.bold ? .semibold : .regular)
            text.append(NSAttributedString(string: line.text + "\n", attributes: [.font: font, .foregroundColor: NSColor.black]))
        }
        let data = NSMutableData()
        var box = page
        guard let consumer = CGDataConsumer(data: data as CFMutableData),
              let ctx = CGContext(consumer: consumer, mediaBox: &box, [kCGPDFContextTitle as String: S.reportTitle] as CFDictionary) else { return Data() }
        let setter = CTFramesetterCreateWithAttributedString(text)
        var start = 0
        repeat {
            ctx.beginPDFPage(nil)
            let frame = CTFramesetterCreateFrame(setter, CFRange(location: start, length: 0), CGPath(rect: page.insetBy(dx: 48, dy: 56), transform: nil), nil)
            CTFrameDraw(frame, ctx)
            let shown = CTFrameGetVisibleStringRange(frame).length
            ctx.endPDFPage()
            if shown == 0 { break }
            start += shown
        } while start < text.length
        ctx.closePDF()
        return data as Data
    }
}

extension BastionModel {
    func report() -> ScanReport {
        let host = Host.current().localizedName ?? "Mac"
        let os = ProcessInfo.processInfo.operatingSystemVersion
        return ScanReport(
            version: Updater.currentVersion, date: Date(), mac: host,
            macOS: "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)",
            lastScan: lastScan, filesChecked: scanned, rules: rulesInfo,
            findings: detections.map { .init(path: $0.url.path, rule: $0.rule, detail: $0.detail, sha256: CodeSign.sha256($0.url)) },
            checks: checks.map { .init(title: $0.title, state: "\($0.state)", detail: $0.detail) },
            quarantine: quarantined.map { .init(originalPath: $0.originalPath, rule: $0.rule, date: $0.date) })
    }

    func exportReport(as type: UTType) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [type]
        panel.nameFieldStringValue = "Bastion-\(Date().formatted(.iso8601.year().month().day())).\(type == .pdf ? "pdf" : "json")"
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let r = report()
        do {
            try (type == .pdf ? r.pdf() : r.json()).write(to: url, options: .atomic)
        } catch {
            showError(S.reportFailed, error)
        }
    }
}
