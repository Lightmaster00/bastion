import CryptoKit
import Foundation

/// A small YARA engine: enough of the language for Apple's XProtect rules.
/// Rules using something it doesn't understand are skipped (and counted), never guessed.
enum Yara {
    struct Unsupported: Error, CustomStringConvertible {
        let description: String
        init(_ d: String) { description = d }
    }

    // MARK: Lexer

    enum Token: Equatable {
        case ident(String)       // rule, and, filesize, uint32, Macho…
        case stringID(String)    // $a, $ (anonymous), $a*
        case countID(String)     // #a
        case offsetID(String)    // @a
        case number(Int64)
        case text(String)        // "…"
        case hex(String)         // { … }
        case regex(String, String) // /…/flags
        case symbol(String)      // ( ) , : = == != < <= > >= .. [ ] + - * \ % & | ^ ~ << >>
    }

    static func tokenize(_ source: String) throws -> [Token] {
        let chars = Array(source.unicodeScalars)
        var i = 0
        var tokens: [Token] = []
        func peek(_ o: Int = 0) -> Unicode.Scalar? { i + o < chars.count ? chars[i + o] : nil }
        func isIdent(_ c: Unicode.Scalar) -> Bool { CharacterSet.alphanumerics.contains(c) || c == "_" }

        while i < chars.count {
            let c = chars[i]
            if CharacterSet.whitespacesAndNewlines.contains(c) { i += 1; continue }
            if c == "/" && peek(1) == "/" { while let p = peek(), p != "\n" { i += 1 }; continue }
            if c == "/" && peek(1) == "*" {
                i += 2
                while i < chars.count && !(chars[i] == "*" && peek(1) == "/") { i += 1 }
                i += 2
                continue
            }
            if c == "\"" {
                i += 1
                var s = ""
                while i < chars.count && chars[i] != "\"" {
                    if chars[i] == "\\", let n = peek(1) {
                        switch n {
                        case "n": s += "\n"; i += 2
                        case "t": s += "\t"; i += 2
                        case "r": s += "\r"; i += 2
                        case "\\": s += "\\"; i += 2
                        case "\"": s += "\""; i += 2
                        case "x":
                            let hex = String(String.UnicodeScalarView(chars[(i + 2)..<min(i + 4, chars.count)]))
                            guard let v = UInt8(hex, radix: 16) else { throw Unsupported("bad escape") }
                            s.unicodeScalars.append(Unicode.Scalar(v))
                            i += 4
                        default: s.unicodeScalars.append(n); i += 2
                        }
                    } else {
                        s.unicodeScalars.append(chars[i]); i += 1
                    }
                }
                i += 1
                tokens.append(.text(s))
                continue
            }
            if c == "{" , let last = tokens.last, last == .symbol("=") {
                // Hex string (inside "strings:" after "=").
                i += 1
                var s = ""
                while i < chars.count && chars[i] != "}" {
                    if chars[i] == "/" && peek(1) == "/" { while let p = peek(), p != "\n" { i += 1 }; continue }
                    s.unicodeScalars.append(chars[i]); i += 1
                }
                i += 1
                tokens.append(.hex(s))
                continue
            }
            if c == "/", let last = tokens.last, last == .symbol("=") {
                i += 1
                var s = ""
                while i < chars.count && chars[i] != "/" {
                    if chars[i] == "\\", let n = peek(1) { s.unicodeScalars.append(chars[i]); s.unicodeScalars.append(n); i += 2; continue }
                    s.unicodeScalars.append(chars[i]); i += 1
                }
                i += 1
                var flags = ""
                while let p = peek(), p == "i" || p == "s" { flags.unicodeScalars.append(p); i += 1 }
                tokens.append(.regex(s, flags))
                continue
            }
            if c == "$" || c == "#" || c == "@" {
                var s = ""
                i += 1
                while let p = peek(), isIdent(p) { s.unicodeScalars.append(p); i += 1 }
                if peek() == "*" { s += "*"; i += 1 }
                switch c {
                case "$": tokens.append(.stringID(s))
                case "#": tokens.append(.countID(s))
                default: tokens.append(.offsetID(s))
                }
                continue
            }
            if CharacterSet.decimalDigits.contains(c) {
                var s = ""
                while let p = peek(), isIdent(p) { s.unicodeScalars.append(p); i += 1 }
                var multiplier: Int64 = 1
                if s.hasSuffix("KB") { multiplier = 1024; s.removeLast(2) } else if s.hasSuffix("MB") { multiplier = 1_048_576; s.removeLast(2) }
                let value = s.lowercased().hasPrefix("0x") ? Int64(s.dropFirst(2), radix: 16) : Int64(s)
                guard let value else { throw Unsupported("number \(s)") }
                tokens.append(.number(value * multiplier))
                continue
            }
            if isIdent(c) {
                var s = ""
                while let p = peek(), isIdent(p) || p == "." { s.unicodeScalars.append(p); i += 1 }
                tokens.append(.ident(s))
                continue
            }
            let two = peek(1).map { String(c) + String($0) } ?? ""
            if ["==", "!=", "<=", ">=", "..", "<<", ">>"].contains(two) { tokens.append(.symbol(two)); i += 2; continue }
            tokens.append(.symbol(String(c)))
            i += 1
        }
        return tokens
    }

    // MARK: Rules

    struct StringDef {
        let id: String
        let regex: NSRegularExpression?
        /// Fast path for plain case-sensitive ASCII text.
        let literal: Data?
    }

    indirect enum Expr {
        case bool(Bool)
        case number(Int64)
        case text(String)
        case filesize
        case ruleRef(String)
        case stringMatch(String)
        case stringAt(String, Expr)
        case stringIn(String, Expr, Expr)
        case count(String)
        case offset(String, Expr)
        case readInt(bits: Int, bigEndian: Bool, signed: Bool, Expr)
        case of(Quantifier, [String])
        case hash(String, Expr, Expr)
        case not(Expr)
        case and(Expr, Expr)
        case or(Expr, Expr)
        case compare(String, Expr, Expr)
        case arith(String, Expr, Expr)
    }

    enum Quantifier { case all, any, none, count(Int) }

    struct Rule {
        let name: String
        let isPrivate: Bool
        let strings: [StringDef]
        let condition: Expr
        let description: String?
    }

    struct RuleSet {
        var rules: [Rule] = []
        var skipped: [String] = []
        var publicRules: [Rule] { rules.filter { !$0.isPrivate } }
    }

    // MARK: Parser

    static func compile(_ source: String) -> RuleSet {
        var set = RuleSet()
        let tokens: [Token]
        do { tokens = try tokenize(source) } catch { return set }
        var i = 0
        while i < tokens.count {
            // Find "rule NAME".
            guard case .ident(let word) = tokens[i], word == "rule" else { i += 1; continue }
            var isPrivate = false
            if i > 0, case .ident(let prev) = tokens[i - 1], prev == "private" { isPrivate = true }
            guard i + 1 < tokens.count, case .ident(let name) = tokens[i + 1] else { i += 1; continue }
            // Body: from "{" to the matching "}" (hex strings are separate tokens, so braces balance).
            var j = i + 2
            while j < tokens.count && tokens[j] != .symbol("{") { j += 1 }
            var depth = 0, end = j
            while end < tokens.count {
                if tokens[end] == .symbol("{") { depth += 1 }
                if tokens[end] == .symbol("}") { depth -= 1; if depth == 0 { break } }
                end += 1
            }
            let body = Array(tokens[min(j + 1, tokens.count)..<min(end, tokens.count)])
            i = end + 1
            do {
                set.rules.append(try parseRule(name: name, isPrivate: isPrivate, body: body))
            } catch {
                set.skipped.append(name)
            }
        }
        return set
    }

    private static func parseRule(name: String, isPrivate: Bool, body: [Token]) throws -> Rule {
        func section(_ label: String) -> [Token]? {
            guard let start = body.indices.first(where: { k in
                if case .ident(label) = body[k], k + 1 < body.count, body[k + 1] == .symbol(":") { return true }
                return false
            }) else { return nil }
            var k = start + 2
            var out: [Token] = []
            while k < body.count {
                if case .ident(let w) = body[k], ["meta", "strings", "condition"].contains(w),
                   k + 1 < body.count, body[k + 1] == .symbol(":") { break }
                out.append(body[k]); k += 1
            }
            return out
        }
        var description: String?
        if let meta = section("meta") {
            for k in meta.indices where meta[k] == .ident("description") {
                if k + 2 < meta.count, case .text(let d) = meta[k + 2] { description = d }
            }
        }
        var strings: [StringDef] = []
        if let defs = section("strings") {
            var k = 0
            while k < defs.count {
                guard case .stringID(let id) = defs[k], k + 2 < defs.count, defs[k + 1] == .symbol("=") else { k += 1; continue }
                let value = defs[k + 2]
                k += 3
                var modifiers = Set<String>()
                while k < defs.count, case .ident(let m) = defs[k] { modifiers.insert(m); k += 1 }
                strings.append(try makeString(id: id, value: value, modifiers: modifiers))
            }
        }
        guard let cond = section("condition"), !cond.isEmpty else { throw Unsupported("no condition") }
        var parser = ConditionParser(tokens: cond)
        let expr = try parser.parseExpression()
        guard parser.atEnd else { throw Unsupported("trailing tokens") }
        return Rule(name: name, isPrivate: isPrivate, strings: strings, condition: expr, description: description)
    }

    static func makeString(id: String, value: Token, modifiers: Set<String>) throws -> StringDef {
        let supported: Set<String> = ["ascii", "wide", "nocase", "fullword", "private"]
        guard modifiers.isSubset(of: supported) else { throw Unsupported("modifier") }
        switch value {
        case .text(let s):
            let bytes = Array(s.unicodeScalars.map { UInt8(truncatingIfNeeded: $0.value) })
            let wide = modifiers.contains("wide")
            let ascii = modifiers.contains("ascii") || !wide
            if ascii && !wide && !modifiers.contains("nocase") && !modifiers.contains("fullword") {
                return StringDef(id: id, regex: nil, literal: Data(bytes))
            }
            var variants: [String] = []
            if ascii { variants.append(bytes.map(escapeByte).joined()) }
            if wide { variants.append(bytes.map { escapeByte($0) + "\\x{00}" }.joined()) }
            var pattern = "(?:" + variants.joined(separator: "|") + ")"
            if modifiers.contains("fullword") { pattern = "(?<![A-Za-z0-9])" + pattern + "(?![A-Za-z0-9])" }
            let options: NSRegularExpression.Options = modifiers.contains("nocase") ? [.caseInsensitive, .dotMatchesLineSeparators] : [.dotMatchesLineSeparators]
            return StringDef(id: id, regex: try NSRegularExpression(pattern: pattern, options: options), literal: nil)
        case .hex(let h):
            return StringDef(id: id, regex: try NSRegularExpression(pattern: try hexToRegex(h), options: [.dotMatchesLineSeparators]), literal: nil)
        case .regex(let r, let flags):
            var options: NSRegularExpression.Options = []
            if flags.contains("i") { options.insert(.caseInsensitive) }
            if flags.contains("s") { options.insert(.dotMatchesLineSeparators) }
            return StringDef(id: id, regex: try NSRegularExpression(pattern: r, options: options), literal: nil)
        default:
            throw Unsupported("string value")
        }
    }

    static func escapeByte(_ b: UInt8) -> String { String(format: "\\x{%02X}", b) }

    /// "{ 4D 5A ?? [2-4] (90 | 91) 4? }" → an ICU regex over Latin-1 text (one character per byte).
    static func hexToRegex(_ hex: String) throws -> String {
        var out = ""
        var s = Substring(hex.filter { !$0.isWhitespace })
        while let c = s.first {
            switch c {
            case "[":
                guard let close = s.firstIndex(of: "]") else { throw Unsupported("jump") }
                let inner = s[s.index(after: s.startIndex)..<close]
                let parts = inner.split(separator: "-", omittingEmptySubsequences: false)
                if parts.count == 1, let n = Int(parts[0]) {
                    out += ".{\(n)}"
                } else if parts.count == 2 {
                    let lo = parts[0].isEmpty ? "0" : String(parts[0])
                    out += ".{\(lo),\(parts[1])}"
                } else { throw Unsupported("jump") }
                s = s[s.index(after: close)...]
            case "(": out += "(?:"; s = s.dropFirst()
            case ")": out += ")"; s = s.dropFirst()
            case "|": out += "|"; s = s.dropFirst()
            default:
                guard s.count >= 2 else { throw Unsupported("hex") }
                let hi = s.first!, lo = s[s.index(after: s.startIndex)]
                s = s.dropFirst(2)
                switch (hi, lo) {
                case ("?", "?"): out += "."
                case ("?", _):
                    guard let l = UInt8(String(lo), radix: 16) else { throw Unsupported("hex") }
                    out += "[" + (0..<16).map { escapeByte(UInt8($0) << 4 | l) }.joined() + "]"
                case (_, "?"):
                    guard let h = UInt8(String(hi), radix: 16) else { throw Unsupported("hex") }
                    out += "[\(escapeByte(h << 4))-\(escapeByte(h << 4 | 0x0F))]"
                default:
                    guard let b = UInt8(String([hi, lo]), radix: 16) else { throw Unsupported("hex") }
                    out += escapeByte(b)
                }
            }
        }
        return out
    }

    struct ConditionParser {
        let tokens: [Token]
        var i = 0
        var atEnd: Bool { i >= tokens.count }

        init(tokens: [Token]) { self.tokens = tokens }

        mutating func peek() -> Token? { i < tokens.count ? tokens[i] : nil }
        mutating func next() -> Token? { defer { i += 1 }; return peek() }
        mutating func expect(_ t: Token) throws { guard next() == t else { throw Unsupported("expected \(t)") } }
        mutating func accept(_ t: Token) -> Bool { if peek() == t { i += 1; return true }; return false }

        mutating func parseExpression() throws -> Expr { try parseOr() }

        mutating func parseOr() throws -> Expr {
            var e = try parseAnd()
            while accept(.ident("or")) { e = .or(e, try parseAnd()) }
            return e
        }

        mutating func parseAnd() throws -> Expr {
            var e = try parseNot()
            while accept(.ident("and")) { e = .and(e, try parseNot()) }
            return e
        }

        mutating func parseNot() throws -> Expr {
            if accept(.ident("not")) { return .not(try parseNot()) }
            return try parseComparison()
        }

        mutating func parseComparison() throws -> Expr {
            let left = try parseSum()
            if case .symbol(let op)? = peek(), ["==", "!=", "<", "<=", ">", ">="].contains(op) {
                i += 1
                return .compare(op, left, try parseSum())
            }
            return left
        }

        mutating func parseSum() throws -> Expr {
            var e = try parseProduct()
            while case .symbol(let op)? = peek(), ["+", "-", "&", "|", "^", "<<", ">>"].contains(op) {
                i += 1
                e = .arith(op, e, try parseProduct())
            }
            return e
        }

        mutating func parseProduct() throws -> Expr {
            var e = try parsePrimary()
            while case .symbol(let op)? = peek(), ["*", "\\", "%"].contains(op) {
                i += 1
                e = .arith(op, e, try parsePrimary())
            }
            return e
        }

        mutating func parsePrimary() throws -> Expr {
            guard let t = next() else { throw Unsupported("end") }
            switch t {
            case .symbol("("):
                let e = try parseExpression()
                try expect(.symbol(")"))
                return e
            case .number(let n):
                if accept(.ident("of")) { return .of(.count(Int(n)), try parseSet()) }
                return .number(n)
            case .text(let s): return .text(s)
            case .countID(let id): return .count(id)
            case .offsetID(let id):
                var index: Expr = .number(1)
                if accept(.symbol("[")) { index = try parseExpression(); try expect(.symbol("]")) }
                return .offset(id, index)
            case .stringID(let id):
                if accept(.ident("at")) { return .stringAt(id, try parseSum()) }
                if accept(.ident("in")) {
                    try expect(.symbol("("))
                    let a = try parseSum()
                    try expect(.symbol(".."))
                    let b = try parseSum()
                    try expect(.symbol(")"))
                    return .stringIn(id, a, b)
                }
                return .stringMatch(id)
            case .ident(let w):
                switch w {
                case "true": return .bool(true)
                case "false": return .bool(false)
                case "filesize": return .filesize
                case "all", "any", "none":
                    try expect(.ident("of"))
                    return .of(w == "all" ? .all : w == "any" ? .any : .none, try parseSet())
                case "hash.md5", "hash.sha1", "hash.sha256":
                    try expect(.symbol("("))
                    let a = try parseSum()
                    try expect(.symbol(","))
                    let b = try parseSum()
                    try expect(.symbol(")"))
                    return .hash(String(w.dropFirst(5)), a, b)
                default:
                    if let read = Self.intReader(w) {
                        try expect(.symbol("("))
                        let at = try parseSum()
                        try expect(.symbol(")"))
                        return .readInt(bits: read.bits, bigEndian: read.be, signed: read.signed, at)
                    }
                    if w.contains(".") || ["for", "entrypoint", "them"].contains(w) { throw Unsupported(w) }
                    return .ruleRef(w)
                }
            default:
                throw Unsupported("token")
            }
        }

        static func intReader(_ w: String) -> (bits: Int, be: Bool, signed: Bool)? {
            var name = w
            let be = name.hasSuffix("be")
            if be { name.removeLast(2) }
            for (prefix, signed) in [("uint", false), ("int", true)] where name.hasPrefix(prefix) {
                if let bits = Int(name.dropFirst(prefix.count)), [8, 16, 32].contains(bits) { return (bits, be, signed) }
            }
            return nil
        }

        mutating func parseSet() throws -> [String] {
            if accept(.ident("them")) { return ["*"] }
            try expect(.symbol("("))
            var ids: [String] = []
            while true {
                guard case .stringID(let id)? = next() else { throw Unsupported("set") }
                ids.append(id)
                if accept(.symbol(")")) { break }
                try expect(.symbol(","))
            }
            return ids
        }
    }

    // MARK: Evaluation

    enum Value {
        case int(Int64), bool(Bool), text(String)

        var truthy: Bool {
            switch self {
            case .bool(let b): return b
            case .int(let n): return n != 0
            case .text(let s): return !s.isEmpty
            }
        }

        var int: Int64? { if case .int(let n) = self { return n }; if case .bool(let b) = self { return b ? 1 : 0 }; return nil }
    }

    /// One file being scanned: data plus lazily computed matches.
    final class Scan {
        let data: Data
        private(set) lazy var text: String = String(data: data, encoding: .isoLatin1) ?? ""
        private var matches: [String: [Int]] = [:]
        private var ruleResults: [String: Bool] = [:]
        private let rules: [String: Rule]

        init(data: Data, rules: [String: Rule]) {
            self.data = data
            self.rules = rules
        }

        func offsets(_ def: StringDef) -> [Int] {
            if let cached = matches[def.id] { return cached }
            var result: [Int] = []
            if let literal = def.literal, !literal.isEmpty {
                var start = data.startIndex
                while start < data.endIndex, let r = data.range(of: literal, in: start..<data.endIndex) {
                    result.append(r.lowerBound - data.startIndex)
                    start = r.lowerBound + 1
                    if result.count > 1000 { break }
                }
            } else if let regex = def.regex {
                let ns = text as NSString
                regex.enumerateMatches(in: text, options: [], range: NSRange(location: 0, length: ns.length)) { m, _, stop in
                    if let m { result.append(m.range.location) }
                    if result.count > 1000 { stop.pointee = true }
                }
            }
            matches[def.id] = result
            return result
        }

        func matches(rule: Rule) -> Bool {
            if let r = ruleResults[rule.name] { return r }
            let r = (try? eval(rule.condition, rule)).map(\.truthy) ?? false
            ruleResults[rule.name] = r
            return r
        }

        private func def(_ id: String, _ rule: Rule) throws -> StringDef {
            guard let d = rule.strings.first(where: { $0.id == id }) else { throw Unsupported("unknown string \(id)") }
            return d
        }

        private func defs(_ pattern: [String], _ rule: Rule) -> [StringDef] {
            if pattern == ["*"] { return rule.strings }
            return rule.strings.filter { s in
                pattern.contains { p in p.hasSuffix("*") ? s.id.hasPrefix(String(p.dropLast())) : s.id == p }
            }
        }

        private func eval(_ e: Expr, _ rule: Rule) throws -> Value {
            switch e {
            case .bool(let b): return .bool(b)
            case .number(let n): return .int(n)
            case .text(let s): return .text(s)
            case .filesize: return .int(Int64(data.count))
            case .ruleRef(let name):
                guard let other = rules[name] else { throw Unsupported("rule \(name)") }
                return .bool(matches(rule: other))
            case .stringMatch(let id):
                let d = try def(id, rule)
                return .bool(!offsets(d).isEmpty)
            case .stringAt(let id, let at):
                let d = try def(id, rule)
                guard let n = try eval(at, rule).int else { return .bool(false) }
                return .bool(offsets(d).contains(Int(n)))
            case .stringIn(let id, let a, let b):
                let d = try def(id, rule)
                guard let lo = try eval(a, rule).int, let hi = try eval(b, rule).int else { return .bool(false) }
                return .bool(offsets(d).contains { Int64($0) >= lo && Int64($0) <= hi })
            case .count(let id):
                let d = try def(id, rule)
                return .int(Int64(offsets(d).count))
            case .offset(let id, let index):
                let d = try def(id, rule)
                guard let k = try eval(index, rule).int else { return .int(-1) }
                let o = offsets(d)
                return .int(k >= 1 && Int(k) <= o.count ? Int64(o[Int(k) - 1]) : -1)
            case .readInt(let bits, let be, let signed, let at):
                guard let off = try eval(at, rule).int, off >= 0, Int(off) + bits / 8 <= data.count else { return .int(0) }
                var v: UInt64 = 0
                for k in 0..<(bits / 8) {
                    let byte = UInt64(data[data.startIndex + Int(off) + k])
                    v |= be ? byte << UInt64((bits / 8 - 1 - k) * 8) : byte << UInt64(k * 8)
                }
                if signed {
                    let shift = UInt64(64 - bits)
                    return .int(Int64(bitPattern: v << shift) >> Int64(shift))
                }
                return .int(Int64(v))
            case .of(let q, let pattern):
                let list = defs(pattern, rule)
                let hits = list.filter { !offsets($0).isEmpty }.count
                switch q {
                case .all: return .bool(!list.isEmpty && hits == list.count)
                case .any: return .bool(hits > 0)
                case .none: return .bool(hits == 0)
                case .count(let n): return .bool(hits >= n)
                }
            case .hash(let kind, let a, let b):
                guard let off = try eval(a, rule).int, let len = try eval(b, rule).int, off >= 0, len >= 0,
                      Int(off + len) <= data.count else { return .text("") }
                let slice = data[(data.startIndex + Int(off))..<(data.startIndex + Int(off + len))]
                let digest: String
                switch kind {
                case "md5": digest = Insecure.MD5.hash(data: slice).map { String(format: "%02x", $0) }.joined()
                case "sha1": digest = Insecure.SHA1.hash(data: slice).map { String(format: "%02x", $0) }.joined()
                default: digest = SHA256.hash(data: slice).map { String(format: "%02x", $0) }.joined()
                }
                return .text(digest)
            case .not(let x):
                let v = try eval(x, rule).truthy
                return .bool(!v)
            case .and(let a, let b):
                let left = try eval(a, rule).truthy
                guard left else { return .bool(false) }
                return .bool(try eval(b, rule).truthy)
            case .or(let a, let b):
                let left = try eval(a, rule).truthy
                if left { return .bool(true) }
                return .bool(try eval(b, rule).truthy)
            case .compare(let op, let a, let b):
                let l = try eval(a, rule), r = try eval(b, rule)
                if case .text(let x) = l, case .text(let y) = r {
                    let xs = x.lowercased(), ys = y.lowercased()
                    return .bool(op == "==" ? xs == ys : op == "!=" ? xs != ys : false)
                }
                guard let x = l.int, let y = r.int else { return .bool(false) }
                switch op {
                case "==": return .bool(x == y)
                case "!=": return .bool(x != y)
                case "<": return .bool(x < y)
                case "<=": return .bool(x <= y)
                case ">": return .bool(x > y)
                default: return .bool(x >= y)
                }
            case .arith(let op, let a, let b):
                guard let x = try eval(a, rule).int, let y = try eval(b, rule).int else { return .int(0) }
                switch op {
                case "+": return .int(x &+ y)
                case "-": return .int(x &- y)
                case "*": return .int(x &* y)
                case "\\": return .int(y == 0 ? 0 : x / y)
                case "%": return .int(y == 0 ? 0 : x % y)
                case "&": return .int(x & y)
                case "|": return .int(x | y)
                case "^": return .int(x ^ y)
                case "<<": return .int(x << y)
                default: return .int(x >> y)
                }
            }
        }
    }

    /// Names of the public rules matching this data.
    static func match(_ data: Data, ruleSet: RuleSet) -> [Rule] {
        let byName = Dictionary(ruleSet.rules.map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })
        let scan = Scan(data: data, rules: byName)
        return ruleSet.publicRules.filter { scan.matches(rule: $0) }
    }
}
