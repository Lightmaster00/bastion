import CoreGraphics
import XCTest
@testable import Bastion

final class ScheduleAndReportTests: XCTestCase {
    private var calendar: Calendar {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "Europe/Paris")!
        return c
    }
    private func date(_ day: Int, _ hour: Int) -> Date {
        calendar.date(from: DateComponents(year: 2026, month: 12, day: day, hour: hour))!
    }

    func testDailyAndWeeklySlots() {
        XCTAssertFalse(ScanSchedule.off.isDue(lastScan: nil, now: date(22, 15), hour: 12, calendar: calendar))
        XCTAssertTrue(ScanSchedule.daily.isDue(lastScan: date(21, 13), now: date(22, 12), hour: 12, calendar: calendar))
        XCTAssertFalse(ScanSchedule.daily.isDue(lastScan: date(22, 12), now: date(22, 20), hour: 12, calendar: calendar))
        XCTAssertFalse(ScanSchedule.daily.isDue(lastScan: date(21, 13), now: date(22, 11), hour: 12, calendar: calendar))
        // Monday 21 December 2026.
        XCTAssertTrue(ScanSchedule.weekly.isDue(lastScan: date(15, 9), now: date(23, 9), hour: 12, calendar: calendar), "missed, caught up")
        XCTAssertFalse(ScanSchedule.weekly.isDue(lastScan: date(21, 12), now: date(27, 9), hour: 12, calendar: calendar))
        XCTAssertTrue(ScanSchedule.weekly.isDue(lastScan: nil, now: date(27, 9), hour: 12, calendar: calendar))
    }

    private func report(findings: Int) -> ScanReport {
        ScanReport(version: "1.0", date: Date(timeIntervalSince1970: 1_800_000_000), mac: "Mac de test", macOS: "15.2",
                   lastScan: Date(timeIntervalSince1970: 1_799_990_000), filesChecked: 4321, rules: "120 rules",
                   findings: (0..<findings).map { .init(path: "/Users/x/Downloads/bad\($0).app", rule: "XProtect_MACOS_\($0)", detail: "Adload", sha256: String(repeating: "a", count: 64)) },
                   checks: [.init(title: "FileVault", state: "ok", detail: "On")],
                   quarantine: [.init(originalPath: "/tmp/evil", rule: "Generic", date: Date(timeIntervalSince1970: 1_799_000_000))])
    }

    func testJSONRoundTrip() throws {
        let r = report(findings: 2)
        let d = JSONDecoder()
        d.dateDecodingStrategy = .iso8601
        XCTAssertEqual(try d.decode(ScanReport.self, from: r.json()), r)
        let text = String(decoding: try r.json(), as: UTF8.self)
        XCTAssertTrue(text.contains("\"filesChecked\" : 4321"))
    }

    func testPDFIsReadableAndGrowsWithFindings() throws {
        func pages(_ data: Data) throws -> Int {
            let doc = try XCTUnwrap(CGPDFDocument(CGDataProvider(data: data as CFData)!))
            return doc.numberOfPages
        }
        let short = report(findings: 1).pdf()
        XCTAssertTrue(short.starts(with: Data("%PDF".utf8)))
        XCTAssertEqual(try pages(short), 1)
        XCTAssertGreaterThan(try pages(report(findings: 120).pdf()), 2)
        XCTAssertTrue(report(findings: 1).lines.contains { $0.text.contains("bad0.app") })
    }
}
