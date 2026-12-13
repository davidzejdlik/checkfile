import AppKit
import Darwin
import Foundation
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Fonts & Cringe Helpers

private enum CringeFont {
    static func papyrus(_ size: CGFloat) -> Font {
        .custom("Papyrus", size: size)
    }
    static func comic(_ size: CGFloat, bold: Bool = false) -> Font {
        let name = bold ? "ComicSansMS-Bold" : "ComicSansMS"
        if NSFont(name: name, size: size) != nil {
            return .custom(name, size: size)
        }
        return .custom("Comic Sans MS", size: size)
    }
    static func impact(_ size: CGFloat) -> Font {
        if NSFont(name: "Impact", size: size) != nil {
            return .custom("Impact", size: size)
        }
        return .system(size: size, weight: .black)
    }
    static func mono(_ size: CGFloat) -> Font {
        .system(size: size, weight: .bold, design: .monospaced)
    }
}

private enum CringeSound {
    static func play(_ name: String, enabled: Bool) {
        guard enabled else { return }
        NSSound(named: NSSound.Name(name))?.play()
    }
}

// MARK: - Modes & Output Parsing

enum HashAlgorithm: String, CaseIterable, Identifiable {
    case sha256 = "sha256"
    case blake3 = "blake3"
    case xxh3   = "xxh3"

    var id: String { rawValue }

    var buttonLabel: String {
        switch self {
        case .sha256: return "SHA-256 🔒"
        case .blake3: return "BLAKE3 ⚡🔒"
        case .xxh3:   return "XXH3-128 🚀💀"
        }
    }

    var hypeLine: String {
        switch self {
        case .sha256: return "CLASSIC HARDWARE CRYPTO • UNIVERSAL STANDARD (.sha256)"
        case .blake3: return "256-BIT CRYPTO TURBO • MULTI-CORE EVEN ON 1 HUGE FILE (.blake3)"
        case .xxh3:   return "NON-CRYPTO LUDICROUS MODE • MAX MEMORY/SSD SPEED FOR BACKUPS (.xxh3)"
        }
    }

    var ext: String {
        switch self {
        case .sha256: return ".sha256"
        case .blake3: return ".blake3"
        case .xxh3:   return ".xxh3"
        }
    }
}

enum CheckMode: String, CaseIterable, Identifiable {
    case compare = "COMPARE STUFF 🔍"
    case generate = "MAKE HASH FILE 📄"
    case verifyFile = "CHECK HASH FILE ✅"

    var id: String { rawValue }
}

enum RunOutcome {
    case idle
    case running
    case match
    case saved
    case mismatch
    case error
    case cancelled
}

struct HashDisplayLine: Identifiable {
    let id = UUID()
    let label: String
    let value: String
    let detail: String
}

// MARK: - Fast PTY-Backed Checkfile Process Runner

private final class SyncOutputBox: @unchecked Sendable {
    private let lock = NSLock()
    private var stdoutData = Data()
    private var stderrText = ""

    func setStdout(_ d: Data) {
        lock.lock()
        stdoutData = d
        lock.unlock()
    }

    func appendStderr(_ s: String) {
        lock.lock()
        stderrText += s
        lock.unlock()
    }

    func snapshot() -> (Data, String) {
        lock.lock()
        defer { lock.unlock() }
        return (stdoutData, stderrText)
    }
}

@MainActor
final class CheckfileRunner: ObservableObject {
    @Published var outcome: RunOutcome = .idle
    @Published var progressFraction: Double = 0.0
    @Published var percentText: String = "0%"
    @Published var bytesText: String = "0 B / 0 B"
    @Published var speedText: String = "0 B/s"
    @Published var filesText: String = ""
    @Published var etaText: String = ""
    @Published var headline: String = "READY TO INSPECT UR FILES BESTIE!!"
    @Published var hashes: [HashDisplayLine] = []
    @Published var warnings: [String] = []
    @Published var mismatchedItems: [String] = []
    @Published var missingItems: [String] = []
    @Published var extraItems: [String] = []
    @Published var rawLog: String = ""
    @Published var errorMessage: String = ""
    @Published var soundEnabled: Bool = true

    private var activeProcess: Process?
    private var cancelRequested = false
    private let ansiRegex = try! NSRegularExpression(pattern: #"\x1B\[[0-9;?]*[A-Za-z]"#)

    var isRunning: Bool {
        outcome == .running
    }

    static func binaryURL() -> URL? {
        if let bundled = Bundle.main.url(forResource: "checkfile", withExtension: nil),
           FileManager.default.isExecutableFile(atPath: bundled.path) {
            return bundled
        }
        let candidates = [
            URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent(".local/bin/checkfile").path,
            "/Users/david/Documents/antigravity/projekty/checkfile/checkfile",
        ]
        for p in candidates where FileManager.default.isExecutableFile(atPath: p) {
            return URL(fileURLWithPath: p)
        }
        return nil
    }

    func cancel() {
        cancelRequested = true
        activeProcess?.terminate()
    }

    func reset() {
        guard !isRunning else { return }
        outcome = .idle
        progressFraction = 0.0
        percentText = "0%"
        bytesText = "0 B / 0 B"
        speedText = "0 B/s"
        filesText = ""
        etaText = ""
        headline = "READY TO INSPECT UR FILES BESTIE!!"
        hashes = []
        warnings = []
        mismatchedItems = []
        missingItems = []
        extraItems = []
        rawLog = ""
        errorMessage = ""
    }

    func runCompare(source: String, target: String, algo: HashAlgorithm, includeJunk: Bool, fullHash: Bool, jobs: Int) {
        var args: [String] = ["-H", algo.rawValue]
        if includeJunk { args.append("-a") }
        if fullHash { args.append("-f") }
        if jobs > 0 {
            args.append("-j")
            args.append(String(jobs))
        }
        args.append("--")
        args.append(source)
        args.append(target)
        execute(args: args, isGenerate: false)
    }

    func runGenerate(target: String, algo: HashAlgorithm, includeJunk: Bool, jobs: Int) {
        var args: [String] = ["-H", algo.rawValue, "-g"]
        if includeJunk { args.append("-a") }
        if jobs > 0 {
            args.append("-j")
            args.append(String(jobs))
        }
        args.append("--")
        args.append(target)
        execute(args: args, isGenerate: true)
    }

    func runVerifyManifest(manifest: String, jobs: Int) {
        var args: [String] = ["-c"]
        if jobs > 0 {
            args.append("-j")
            args.append(String(jobs))
        }
        args.append("--")
        args.append(manifest)
        execute(args: args, isGenerate: false)
    }

    private func execute(args: [String], isGenerate: Bool) {
        guard !isRunning else { return }
        guard let binURL = Self.binaryURL() else {
            outcome = .error
            headline = "WHOOPSIE!! EMBEDDED CHECKFILE BINARY MISSING!!"
            errorMessage = "Could not locate bundled checkfile executable."
            CringeSound.play("Basso", enabled: soundEnabled)
            return
        }

        cancelRequested = false
        outcome = .running
        progressFraction = 0.0
        percentText = "0%"
        bytesText = "Warming up engines..."
        speedText = "---"
        filesText = ""
        etaText = ""
        headline = "INSPECTING UR FILES SUPER HARD RN!!!"
        hashes = []
        warnings = []
        mismatchedItems = []
        missingItems = []
        extraItems = []
        rawLog = ""
        errorMessage = ""

        let soundOn = soundEnabled
        let process = Process()
        process.executableURL = binURL
        process.arguments = args

        let stdoutPipe = Pipe()
        process.standardOutput = stdoutPipe

        // Attach a real 160-col PTY to stderr so the CLI binary streams live 20 FPS progress frames
        var masterFD: Int32 = -1
        var slaveFD: Int32 = -1
        var ws = winsize(ws_row: 40, ws_col: 160, ws_xpixel: 0, ws_ypixel: 0)
        var fallbackErrPipe: Pipe?
        if Darwin.openpty(&masterFD, &slaveFD, nil, nil, &ws) == 0 {
            process.standardError = FileHandle(fileDescriptor: slaveFD, closeOnDealloc: false)
        } else {
            let p = Pipe()
            fallbackErrPipe = p
            process.standardError = p
        }

        activeProcess = process

        let ioGroup = DispatchGroup()
        let outBox = SyncOutputBox()

        ioGroup.enter()
        DispatchQueue.global(qos: .userInteractive).async {
            defer { ioGroup.leave() }
            outBox.setStdout(stdoutPipe.fileHandleForReading.readDataToEndOfFile())
        }

        let capturedMasterFD = masterFD
        let capturedRegex = ansiRegex

        if capturedMasterFD >= 0 {
            ioGroup.enter()
            DispatchQueue.global(qos: .userInteractive).async { [weak self] in
                defer {
                    close(capturedMasterFD)
                    ioGroup.leave()
                }
                var buf = [UInt8](repeating: 0, count: 4096)
                var carry = Data()
                var lastEmit = DispatchTime.now().uptimeNanoseconds

                while true {
                    let n = Darwin.read(capturedMasterFD, &buf, buf.count)
                    if n > 0 {
                        carry.append(contentsOf: buf[0..<n])
                        let now = DispatchTime.now().uptimeNanoseconds
                        if now &- lastEmit >= 35_000_000 { // ~28 Hz UI refresh cap
                            lastEmit = now
                            if let chunkStr = String(data: carry, encoding: .utf8) {
                                let clean = Self.stripANSI(chunkStr, regex: capturedRegex)
                                if let latestFrame = clean.split(separator: "\r", omittingEmptySubsequences: true)
                                    .reversed().first(where: { $0.contains("%") }) {
                                    let frameStr = String(latestFrame)
                                    Task { @MainActor [weak self] in
                                        self?.applyProgressFrame(frameStr)
                                    }
                                }
                                if clean.contains("Error:") {
                                    outBox.appendStderr(clean)
                                }
                                carry.removeAll(keepingCapacity: true)
                            }
                        }
                    } else if n == 0 {
                        break
                    } else {
                        if errno == EINTR { continue }
                        // EIO is normal EOF when child closes slave PTY on macOS
                        break
                    }
                }
                if !carry.isEmpty, let tailStr = String(data: carry, encoding: .utf8) {
                    let clean = Self.stripANSI(tailStr, regex: capturedRegex)
                    if clean.contains("Error:") {
                        outBox.appendStderr(clean)
                    }
                }
            }
        } else if let errPipe = fallbackErrPipe {
            ioGroup.enter()
            DispatchQueue.global(qos: .utility).async {
                defer { ioGroup.leave() }
                let d = errPipe.fileHandleForReading.readDataToEndOfFile()
                outBox.appendStderr(String(data: d, encoding: .utf8) ?? "")
            }
        }

        process.terminationHandler = { [weak self] proc in
            let exitStatus = proc.terminationStatus
            ioGroup.notify(queue: .main) {
                let (outData, errStr) = outBox.snapshot()
                Task { @MainActor [weak self] in
                    guard let self else { return }
                    self.activeProcess = nil
                    let outStr = String(data: outData, encoding: .utf8) ?? ""
                    let cleanOut = Self.stripANSI(outStr, regex: self.ansiRegex)
                    let cleanErr = Self.stripANSI(errStr, regex: self.ansiRegex)
                    self.rawLog = [cleanOut, cleanErr]
                        .filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
                        .joined(separator: "\n")

                    if self.cancelRequested {
                        self.outcome = .cancelled
                        self.headline = "CHILL OUT BRO!! VERIFICATION CANCELLED ✋"
                        CringeSound.play("Funk", enabled: soundOn)
                        return
                    }

                    self.parseFinishedOutput(cleanOut, stderr: cleanErr, exitCode: exitStatus,
                                             isGenerate: isGenerate, soundOn: soundOn)
                }
            }
        }

        do {
            try process.run()
            if slaveFD >= 0 {
                // Close parent's copy of slave FD immediately so master gets EOF/EIO when child exits
                close(slaveFD)
            }
        } catch {
            if masterFD >= 0 { close(masterFD) }
            if slaveFD >= 0 { close(slaveFD) }
            activeProcess = nil
            outcome = .error
            headline = "RIP!! FAILED TO LAUNCH CHECKFILE 💀"
            errorMessage = error.localizedDescription
            CringeSound.play("Basso", enabled: soundOn)
        }
    }

    nonisolated private static func stripANSI(_ s: String, regex: NSRegularExpression) -> String {
        let range = NSRange(s.startIndex..<s.endIndex, in: s)
        return regex.stringByReplacingMatches(in: s, options: [], range: range, withTemplate: "")
    }

    private func applyProgressFrame(_ frame: String) {
        guard outcome == .running else { return }
        let parts = frame.components(separatedBy: " · ")
        for rawPart in parts {
            let p = rawPart.trimmingCharacters(in: .whitespacesAndNewlines)
            if let pctIdx = p.lastIndex(of: "%") {
                let prefix = p[..<pctIdx]
                let digits = prefix.reversed().prefix(while: { $0.isNumber || $0 == "." }).reversed()
                if let val = Double(String(digits)) {
                    progressFraction = min(max(val / 100.0, 0.0), 1.0)
                    percentText = "\(Int(val.rounded()))%"
                }
            } else if p.contains(" / ") {
                bytesText = p
            } else if p.contains("/s") {
                speedText = p
            } else if p.contains(" files") || p.contains(" file") {
                filesText = p
            } else if p.hasPrefix("ETA ") {
                etaText = p
            }
        }
    }

    private func parseFinishedOutput(_ stdout: String, stderr: String, exitCode: Int32,
                                     isGenerate: Bool, soundOn: Bool) {
        enum Section { case none, mismatched, missing, extra }
        var section: Section = .none

        let lines = stdout.components(separatedBy: .newlines)
        var parsedHashes: [HashDisplayLine] = []
        var parsedWarnings: [String] = []
        var parsedMismatched: [String] = []
        var parsedMissing: [String] = []
        var parsedExtra: [String] = []
        var summaryLine = ""

        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty {
                section = .none
                continue
            }
            if line.hasPrefix("Warning:") {
                parsedWarnings.append(line)
                continue
            }
            if line.hasPrefix("Mismatched (") { section = .mismatched; continue }
            if line.hasPrefix("Missing in copy (") || line.hasPrefix("Missing (") { section = .missing; continue }
            if line.hasPrefix("Extra in copy (") { section = .extra; continue }

            let prefixes = ["Source:", "Copy:", "Expected:", "SHA-256:", "BLAKE3:", "XXH3-128:", "Folder:"]
            var matchedPrefix: String?
            for pre in prefixes where line.hasPrefix(pre) {
                matchedPrefix = pre
                break
            }
            if let pre = matchedPrefix {
                let rest = line.dropFirst(pre.count).trimmingCharacters(in: .whitespaces)
                if let parenIdx = rest.firstIndex(of: "(") {
                    let mainVal = rest[..<parenIdx].trimmingCharacters(in: .whitespaces)
                    let det = String(rest[parenIdx...]).trimmingCharacters(in: CharacterSet(charactersIn: "()"))
                    parsedHashes.append(HashDisplayLine(label: String(pre.dropLast()), value: mainVal, detail: det))
                } else {
                    parsedHashes.append(HashDisplayLine(label: String(pre.dropLast()), value: rest, detail: ""))
                }
                continue
            }

            if line.hasPrefix("✓ ") || line.hasPrefix("✗ ") {
                summaryLine = line
                continue
            }

            switch section {
            case .mismatched:
                parsedMismatched.append(line)
            case .missing:
                parsedMissing.append(line)
            case .extra:
                parsedExtra.append(line)
            case .none:
                break
            }
        }

        hashes = parsedHashes
        warnings = parsedWarnings
        mismatchedItems = parsedMismatched
        missingItems = parsedMissing
        extraItems = parsedExtra

        if exitCode == 0 {
            progressFraction = 1.0
            percentText = "100%"
            etaText = "DONE!!"
            outcome = isGenerate ? .saved : .match
            if !summaryLine.isEmpty {
                headline = isGenerate
                    ? "CHECKSUM FILE DROPPED IN UR FOLDER!! 💾🔥\n\(summaryLine)"
                    : "OMG THEY MATCH BESTIE!! NO CAP 💯🔥✨\n\(summaryLine)"
            } else {
                headline = isGenerate ? "SAVED SUCCESSFULLY!!" : "100% MATCH!!"
            }
            CringeSound.play("Hero", enabled: soundOn)
        } else if exitCode == 1 {
            progressFraction = 1.0
            outcome = .mismatch
            headline = "🚨 SUS ALERT!! FILES DO NOT MATCH!! 🚨\n\(summaryLine.isEmpty ? "Checksums differ!" : summaryLine)"
            CringeSound.play("Basso", enabled: soundOn)
        } else {
            outcome = .error
            let errTrim = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            errorMessage = errTrim.isEmpty ? "Exited with status \(exitCode)." : errTrim
            headline = "💀 BRUH MOMENT — SOMETHING FAILED 💀"
            CringeSound.play("Basso", enabled: soundOn)
        }
    }
}

// MARK: - Cringe UI Components

private struct RainbowMarquee: View {
    let text: String
    let phase: Double

    var body: some View {
        GeometryReader { geo in
            let w = geo.size.width + 620
            let offset = -(phase * 140.0).truncatingRemainder(dividingBy: max(w, 1))
            HStack(spacing: 36) {
                ForEach(0..<3, id: \.self) { _ in
                    Text(text)
                        .font(CringeFont.comic(13, bold: true))
                        .foregroundColor(.yellow)
                        .shadow(color: .red, radius: 0, x: 1.5, y: 1.5)
                        .fixedSize()
                }
            }
            .offset(x: offset + 100)
            .frame(maxHeight: .infinity, alignment: .center)
        }
        .frame(height: 28)
        .background(
            LinearGradient(
                colors: [.black, Color(red: 0.45, green: 0, blue: 0.55), .black],
                startPoint: .leading, endPoint: .trailing
            )
        )
        .overlay(Rectangle().stroke(Color(red: 0, green: 1, blue: 0), lineWidth: 2))
        .clipped()
    }
}

private struct SpinBadge: View {
    let text: String
    let phase: Double

    var body: some View {
        ZStack {
            Circle()
                .fill(Color.yellow)
                .frame(width: 78, height: 78)
                .overlay(Circle().stroke(Color.red, style: StrokeStyle(lineWidth: 3.5, dash: [6, 4])))
                .shadow(color: .black, radius: 0, x: 3, y: 3)
            Text(text)
                .font(CringeFont.comic(11, bold: true))
                .foregroundColor(.red)
                .multilineTextAlignment(.center)
                .padding(6)
        }
        .rotationEffect(.degrees(sin(phase * 3.0) * 14.0))
        .scaleEffect(1.0 + 0.06 * sin(phase * 5.0))
    }
}

private struct MascotCorner: View {
    let outcome: RunOutcome
    let phase: Double

    private var speechText: String {
        switch outcome {
        case .idle:      return "DROP UR FILES HERE BESTIE 👇"
        case .running:   return "INSPECTING UR FILES SUPER HARD RN!! 🔍💨"
        case .match:     return "YOOO 100% IDENTICAL!! 💯🔥✨"
        case .saved:     return "CHECKSUM FILE SAVED FR FR 💾😎"
        case .mismatch:  return "🚨 AYOOO THIS COPY IS CORRUPTED 🚨"
        case .error:     return "OOPSIE WOOPSIE WE DID A FUCKY WUCKY 💀"
        case .cancelled: return "CHILL OUT MAN U STOPPED ME ✋😤"
        }
    }

    private var frameColor: Color {
        switch outcome {
        case .idle:      return .yellow
        case .running:   return .cyan
        case .match, .saved: return Color(red: 0, green: 1, blue: 0)
        case .mismatch, .error: return .red
        case .cancelled: return .orange
        }
    }

    var body: some View {
        HStack(spacing: 12) {
            ZStack(alignment: .topTrailing) {
                Group {
                    if let url = Bundle.main.url(forResource: "mascot", withExtension: "png"),
                       let nsImg = NSImage(contentsOf: url) {
                        Image(nsImage: nsImg)
                            .resizable()
                            .aspectRatio(contentMode: .fill)
                    } else {
                        Text("🕵️‍♂️📄")
                            .font(.system(size: 56))
                    }
                }
                .frame(width: 118, height: 92)
                .background(Color.black)
                .clipShape(RoundedRectangle(cornerRadius: 12))
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(frameColor, lineWidth: 5))
                .shadow(color: Color(red: 1, green: 0, blue: 1), radius: 0, x: 4, y: 4)
                .rotationEffect(.degrees(
                    outcome == .running ? sin(phase * 28.0) * 6.0 : sin(phase * 2.2) * 3.0
                ))
                .offset(
                    x: outcome == .running ? cos(phase * 33.0) * 3.0 : 0,
                    y: outcome == .running ? sin(phase * 29.0) * 3.0 : 0
                )

                SpinBadge(text: "CLI\nFREE!\n100%", phase: phase)
                    .scaleEffect(0.58)
                    .offset(x: 20, y: -18)
            }

            Text(speechText)
                .font(CringeFont.comic(14, bold: true))
                .foregroundColor(.black)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(Color.yellow)
                .clipShape(RoundedRectangle(cornerRadius: 14))
                .overlay(RoundedRectangle(cornerRadius: 14).stroke(Color.red, lineWidth: 3))
                .shadow(color: .black, radius: 0, x: 3, y: 3)
        }
    }
}

private struct CringeDropCard: View {
    let title: String
    let accent: Color
    let allowRawHash: Bool
    @Binding var pathText: String
    @State private var isDropTarget = false
    let soundEnabled: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(title)
                    .font(CringeFont.comic(14, bold: true))
                    .foregroundColor(.black)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 2)
                    .background(accent)
                    .overlay(Rectangle().stroke(Color.black, lineWidth: 2))
                Spacer()
                if !pathText.isEmpty {
                    Button("CLEAR ❌") {
                        CringeSound.play("Pop", enabled: soundEnabled)
                        pathText = ""
                    }
                    .buttonStyle(.plain)
                    .font(CringeFont.comic(11, bold: true))
                    .foregroundColor(.white)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Color.red)
                    .overlay(Rectangle().stroke(Color.black, lineWidth: 2))
                }
            }

            HStack(spacing: 8) {
                TextField(
                    allowRawHash
                        ? "Drop file/folder OR paste path or hex hash..."
                        : "Drag & drop a file or folder here, or click BROWSE!!",
                    text: $pathText
                )
                .textFieldStyle(.plain)
                .font(CringeFont.mono(12))
                .foregroundColor(.black)
                .padding(8)
                .background(Color.white)
                .overlay(Rectangle().stroke(Color.black, lineWidth: 2.5))

                Button("📁 FILE/FOLDER") {
                    CringeSound.play("Pop", enabled: soundEnabled)
                    pickFileOrFolder()
                }
                .buttonStyle(.plain)
                .font(CringeFont.comic(12, bold: true))
                .foregroundColor(.black)
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .background(Color.yellow)
                .overlay(Rectangle().stroke(Color.black, lineWidth: 2.5))
                .shadow(color: .black, radius: 0, x: 2, y: 2)
            }
        }
        .padding(10)
        .background(isDropTarget ? Color(red: 0, green: 1, blue: 0) : Color(red: 0.92, green: 0.96, blue: 1.0))
        .overlay(
            Rectangle().stroke(
                isDropTarget ? Color.red : Color.blue,
                style: StrokeStyle(lineWidth: 4, dash: isDropTarget ? [8, 4] : [])
            )
        )
        .shadow(color: .black, radius: 0, x: 4, y: 4)
        .onDrop(of: [UTType.fileURL.identifier], isTargeted: $isDropTarget) { providers in
            guard let item = providers.first else { return false }
            item.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { obj, _ in
                var droppedURL: URL?
                if let url = obj as? URL {
                    droppedURL = url
                } else if let data = obj as? Data,
                          let str = String(data: data, encoding: .utf8) {
                    droppedURL = URL(string: str)
                }
                if let u = droppedURL {
                    DispatchQueue.main.async {
                        CringeSound.play("Pop", enabled: soundEnabled)
                        pathText = u.path
                    }
                }
            }
            return true
        }
    }

    private func pickFileOrFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = false
        panel.prompt = "SELECT THIS BAD BOY 👉"
        if panel.runModal() == .OK, let url = panel.url {
            pathText = url.path
        }
    }
}

private struct CringeRainbowBar: View {
    let fraction: Double
    let phase: Double

    var body: some View {
        GeometryReader { geo in
            let w = max(geo.size.width, 1)
            let fillW = w * CGFloat(min(max(fraction, 0.0), 1.0))
            ZStack(alignment: .leading) {
                Rectangle()
                    .fill(Color.black)
                LinearGradient(
                    colors: [
                        .red, .orange, .yellow, Color(red: 0, green: 1, blue: 0),
                        .cyan, .blue, Color(red: 1, green: 0, blue: 1), .red
                    ],
                    startPoint: UnitPoint(x: -(phase.truncatingRemainder(dividingBy: 1.0)), y: 0.5),
                    endPoint: UnitPoint(x: 1.0 - (phase.truncatingRemainder(dividingBy: 1.0)), y: 0.5)
                )
                .frame(width: fillW)
                Text("  \(Int((fraction * 100.0).rounded()))% TURBO BLASTING...")
                    .font(CringeFont.comic(13, bold: true))
                    .foregroundColor(.white)
                    .shadow(color: .black, radius: 0, x: 1.5, y: 1.5)
            }
        }
        .frame(height: 28)
        .overlay(Rectangle().stroke(Color.yellow, lineWidth: 3))
        .overlay(Rectangle().stroke(Color.black, lineWidth: 1))
    }
}

// MARK: - Main ContentView

struct ContentView: View {
    @StateObject private var runner = CheckfileRunner()
    @State private var mode: CheckMode = .compare
    @State private var algo: HashAlgorithm = .sha256
    @State private var sourcePath: String = ""
    @State private var copyPath: String = ""
    @State private var genPath: String = ""
    @State private var checkManifestPath: String = ""

    @State private var includeJunk: Bool = false
    @State private var fullHash: Bool = false
    @State private var jobs: Int = max(1, ProcessInfo.processInfo.activeProcessorCount)
    @State private var showRawLog: Bool = false

    private let startTime = Date()

    var body: some View {
        TimelineView(.animation(minimumInterval: 1.0 / 20.0)) { tl in
            let phase = tl.date.timeIntervalSince(startTime)
            ZStack {
                clashingBackground(phase: phase)

                VStack(spacing: 10) {
                    RainbowMarquee(
                        text: "★ NO TERMINAL REQUIRED EDITION ★ SHA-256 / BLAKE3 / XXH3-128 TURBO BLASTING ★ GRAPHIC DESIGN IS MY PASSION ★ 100% NOT A VIRUS ★ BUILT FOR CLI HATERS ★",
                        phase: phase
                    )

                    // Obnoxious WordArt Header + Sound Toggle
                    HStack(alignment: .center) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("✨ CheckFile ULTRA PRO MAX 3000™ ✨")
                                .font(CringeFont.papyrus(28))
                                .foregroundColor(.yellow)
                                .shadow(color: .red, radius: 0, x: 2, y: 2)
                                .shadow(color: .black, radius: 0, x: 4, y: 4)
                            Text("NO BASH PROMPTS WERE HARMED • POWERED BY HARDWARE CRYPTO")
                                .font(CringeFont.comic(11, bold: true))
                                .foregroundColor(.black)
                                .padding(.horizontal, 6)
                                .background(Color(red: 0, green: 1, blue: 0))
                        }
                        Spacer()
                        Button(runner.soundEnabled ? "🔊 CRINGE SFX: ON" : "🔇 MUTED (BORING)") {
                            runner.soundEnabled.toggle()
                            if runner.soundEnabled { CringeSound.play("Pop", enabled: true) }
                        }
                        .buttonStyle(.plain)
                        .font(CringeFont.comic(12, bold: true))
                        .foregroundColor(.black)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(runner.soundEnabled ? Color.yellow : Color.gray)
                        .overlay(Rectangle().stroke(Color.black, lineWidth: 3))
                        .shadow(color: .black, radius: 0, x: 2, y: 2)
                    }
                    .padding(.horizontal, 16)

                    // Animated Featureless Mascot + Mode Tabs
                    HStack(alignment: .center, spacing: 12) {
                        MascotCorner(outcome: runner.outcome, phase: phase)
                        Spacer()
                    }
                    .padding(.horizontal, 16)

                    HStack(spacing: 8) {
                        ForEach(CheckMode.allCases) { m in
                            Button(m.rawValue) {
                                CringeSound.play("Pop", enabled: runner.soundEnabled)
                                mode = m
                                runner.reset()
                            }
                            .buttonStyle(.plain)
                            .font(CringeFont.comic(14, bold: true))
                            .foregroundColor(mode == m ? .red : .black)
                            .padding(.horizontal, 14)
                            .padding(.vertical, 7)
                            .background(mode == m ? Color.yellow : Color(red: 0, green: 1, blue: 1))
                            .overlay(Rectangle().stroke(Color.black, lineWidth: mode == m ? 4 : 2.5))
                            .shadow(color: .black, radius: 0, x: mode == m ? 4 : 2, y: mode == m ? 4 : 2)
                        }
                        Spacer()
                    }
                    .padding(.horizontal, 16)

                    // Algorithm Selector Strip
                    if mode != .verifyFile {
                        VStack(alignment: .leading, spacing: 5) {
                            HStack(spacing: 8) {
                                Text("ALGO ⚡:")
                                    .font(CringeFont.comic(12, bold: true))
                                    .foregroundColor(.black)
                                ForEach(HashAlgorithm.allCases) { a in
                                    Button(a.buttonLabel) {
                                        CringeSound.play("Pop", enabled: runner.soundEnabled)
                                        algo = a
                                        runner.reset()
                                    }
                                    .buttonStyle(.plain)
                                    .font(CringeFont.comic(12, bold: true))
                                    .foregroundColor(algo == a ? .yellow : .black)
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 5)
                                    .background(algo == a ? Color.purple : Color.white)
                                    .overlay(Rectangle().stroke(Color.black, lineWidth: algo == a ? 3.5 : 2))
                                    .shadow(color: .black, radius: 0, x: algo == a ? 3 : 1, y: algo == a ? 3 : 1)
                                }
                                Spacer()
                            }
                            Text("👉 \(algo.hypeLine)")
                                .font(CringeFont.mono(10))
                                .foregroundColor(.black)
                        }
                        .padding(8)
                        .background(Color(red: 1.0, green: 0.72, blue: 0.96))
                        .overlay(Rectangle().stroke(Color.black, lineWidth: 3))
                        .padding(.horizontal, 16)
                    }

                    ScrollView {
                        VStack(spacing: 12) {
                            modeInputsPanel

                            // Options Strip
                            HStack(spacing: 16) {
                                Toggle("Include OS Junk (-a)", isOn: $includeJunk)
                                    .font(CringeFont.comic(12, bold: true))
                                    .foregroundColor(.black)
                                if mode == .compare {
                                    Toggle("Force Full Hash (-f)", isOn: $fullHash)
                                        .font(CringeFont.comic(12, bold: true))
                                        .foregroundColor(.black)
                                }
                                Spacer()
                                Stepper("Threads (-j \(jobs))", value: $jobs, in: 1...32)
                                    .font(CringeFont.comic(12, bold: true))
                                    .foregroundColor(.black)
                            }
                            .padding(10)
                            .background(Color.yellow.opacity(0.92))
                            .overlay(Rectangle().stroke(Color.black, lineWidth: 3))

                            // Giant Go / Cancel Button
                            HStack(spacing: 12) {
                                Button(action: startAction) {
                                    Text(runner.isRunning ? "⏳ BLASTING AT LUDICROUS SPEED..." : actionButtonTitle)
                                        .font(CringeFont.impact(22))
                                        .foregroundColor(.white)
                                        .frame(maxWidth: .infinity)
                                        .padding(.vertical, 12)
                                        .background(
                                            LinearGradient(
                                                colors: runner.isRunning
                                                    ? [.orange, .red]
                                                    : [Color(red: 0.95, green: 0, blue: 0.4), Color(red: 0.1, green: 0.85, blue: 0.1)],
                                                startPoint: .leading, endPoint: .trailing
                                            )
                                        )
                                        .overlay(Rectangle().stroke(Color.black, lineWidth: 4))
                                        .shadow(color: .black, radius: 0, x: 5, y: 5)
                                }
                                .buttonStyle(.plain)
                                .disabled(runner.isRunning)

                                if runner.isRunning {
                                    Button("ABORT 🛑") {
                                        runner.cancel()
                                    }
                                    .buttonStyle(.plain)
                                    .font(CringeFont.impact(18))
                                    .foregroundColor(.yellow)
                                    .padding(.horizontal, 16)
                                    .padding(.vertical, 14)
                                    .background(Color.red)
                                    .overlay(Rectangle().stroke(Color.black, lineWidth: 4))
                                    .shadow(color: .black, radius: 0, x: 4, y: 4)
                                }
                            }

                            // Speed & Results Box
                            statusAndResultsPanel(phase: phase)
                        }
                        .padding(.horizontal, 16)
                        .padding(.bottom, 10)
                    }

                    // Obnoxious Retro Footer
                    HStack {
                        Text("VISITOR #00042069")
                            .font(CringeFont.mono(11))
                            .foregroundColor(.red)
                            .padding(.horizontal, 6)
                            .background(Color.black)
                            .overlay(Rectangle().stroke(Color.gray, lineWidth: 2))
                        Spacer()
                        Text("BEST VIEWED IN 800×600 • MADE WITH ❤️ & PAPYRUS")
                            .font(CringeFont.comic(11, bold: true))
                            .foregroundColor(.white)
                            .shadow(color: .black, radius: 0, x: 1, y: 1)
                        Spacer()
                        Text("ENGINE: v1.3.0 TURBO")
                            .font(CringeFont.mono(11))
                            .foregroundColor(Color(red: 0, green: 1, blue: 0))
                            .padding(.horizontal, 6)
                            .background(Color.black)
                    }
                    .padding(.horizontal, 16)
                    .padding(.bottom, 8)
                }
            }
        }
        .frame(minWidth: 780, minHeight: 700)
    }

    @ViewBuilder
    private func clashingBackground(phase: Double) -> some View {
        let baseGrad = LinearGradient(
            colors: [
                Color(red: 1.0, green: 0.0, blue: 0.9),
                Color(red: 0.0, green: 1.0, blue: 1.0),
                Color(red: 0.55, green: 1.0, blue: 0.0),
                Color(red: 1.0, green: 0.9, blue: 0.0),
            ],
            startPoint: UnitPoint(x: 0.5 + 0.5 * sin(phase * 0.6), y: 0),
            endPoint: UnitPoint(x: 0.5 - 0.5 * sin(phase * 0.6), y: 1)
        )
        ZStack {
            baseGrad
            if runner.outcome == .mismatch {
                Color.red.opacity(0.25 + 0.15 * sin(phase * 14.0))
            } else if runner.outcome == .match || runner.outcome == .saved {
                Color(red: 0, green: 1, blue: 0).opacity(0.22)
            }
        }
        .ignoresSafeArea()
    }

    @ViewBuilder
    private var modeInputsPanel: some View {
        switch mode {
        case .compare:
            VStack(spacing: 8) {
                CringeDropCard(
                    title: "STEP 1: ORIGINAL SOURCE (FILE OR FOLDER) 👇",
                    accent: Color(red: 0, green: 1, blue: 1),
                    allowRawHash: false,
                    pathText: $sourcePath,
                    soundEnabled: runner.soundEnabled
                )
                HStack {
                    Spacer()
                    Button("SWAP SOURCE ↔️ COPY") {
                        CringeSound.play("Pop", enabled: runner.soundEnabled)
                        let tmp = sourcePath
                        sourcePath = copyPath
                        copyPath = tmp
                    }
                    .buttonStyle(.plain)
                    .font(CringeFont.comic(12, bold: true))
                    .foregroundColor(.black)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 3)
                    .background(Color.yellow)
                    .overlay(Rectangle().stroke(Color.black, lineWidth: 2))
                    Spacer()
                }
                CringeDropCard(
                    title: "STEP 2: COPY TO VERIFY (OR RAW \(algo.buttonLabel) HASH) 👇",
                    accent: Color(red: 0, green: 1, blue: 0),
                    allowRawHash: true,
                    pathText: $copyPath,
                    soundEnabled: runner.soundEnabled
                )
            }
        case .generate:
            CringeDropCard(
                title: "PICK A FILE OR FOLDER TO GENERATE \(algo.ext.uppercased()) FOR 👇",
                accent: Color(red: 0, green: 1, blue: 1),
                allowRawHash: false,
                pathText: $genPath,
                soundEnabled: runner.soundEnabled
            )
        case .verifyFile:
            CringeDropCard(
                title: "PICK A .SHA256 / .BLAKE3 / .XXH3 CHECKSUM FILE TO VERIFY 👇",
                accent: Color(red: 0, green: 1, blue: 0),
                allowRawHash: false,
                pathText: $checkManifestPath,
                soundEnabled: runner.soundEnabled
            )
        }
    }

    private var actionButtonTitle: String {
        switch mode {
        case .compare:    return "🚀 SMASH THAT VERIFY BUTTON!! (\(algo.buttonLabel)) 🚀"
        case .generate:   return "💾 GENERATE \(algo.ext.uppercased()) CHECKSUMS!! 💾"
        case .verifyFile: return "✅ VERIFY FROM CHECKSUM FILE!! ✅"
        }
    }

    private func startAction() {
        CringeSound.play("Pop", enabled: runner.soundEnabled)
        switch mode {
        case .compare:
            let s = sourcePath.trimmingCharacters(in: .whitespacesAndNewlines)
            let c = copyPath.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !s.isEmpty && !c.isEmpty else {
                runner.outcome = .error
                runner.headline = "BRO U FORGOT TO PICK BOTH PATHS 💀"
                runner.errorMessage = "Drop or select both a Source and a Copy (or paste a hex hash)."
                CringeSound.play("Basso", enabled: runner.soundEnabled)
                return
            }
            runner.runCompare(source: s, target: c, algo: algo, includeJunk: includeJunk, fullHash: fullHash, jobs: jobs)
        case .generate:
            let g = genPath.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !g.isEmpty else {
                runner.outcome = .error
                runner.headline = "PICK A FILE OR FOLDER FIRST BESTIE 💀"
                runner.errorMessage = "Drop or browse a target path."
                CringeSound.play("Basso", enabled: runner.soundEnabled)
                return
            }
            runner.runGenerate(target: g, algo: algo, includeJunk: includeJunk, jobs: jobs)
        case .verifyFile:
            let m = checkManifestPath.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !m.isEmpty else {
                runner.outcome = .error
                runner.headline = "DROP A CHECKSUM FILE FIRST 💀"
                runner.errorMessage = "Drop or browse a .sha256, .blake3, or .xxh3 file."
                CringeSound.play("Basso", enabled: runner.soundEnabled)
                return
            }
            runner.runVerifyManifest(manifest: m, jobs: jobs)
        }
    }

    @ViewBuilder
    private func statusAndResultsPanel(phase: Double) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            if runner.outcome == .running || runner.progressFraction > 0 {
                VStack(alignment: .leading, spacing: 6) {
                    Text("🚀 ZOOMIES SPEED METER: \(runner.speedText)")
                        .font(CringeFont.comic(14, bold: true))
                        .foregroundColor(.yellow)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .background(Color.black)

                    CringeRainbowBar(fraction: runner.progressFraction, phase: phase)

                    HStack {
                        Text("📦 \(runner.bytesText)")
                        if !runner.filesText.isEmpty {
                            Text("• 🗂️ \(runner.filesText)")
                        }
                        Spacer()
                        if !runner.etaText.isEmpty {
                            Text("⏱️ \(runner.etaText)")
                        }
                    }
                    .font(CringeFont.comic(12, bold: true))
                    .foregroundColor(.black)
                }
            }

            // Big Dramatic Verdict Headline
            Text(runner.headline)
                .font(CringeFont.impact(18))
                .foregroundColor(runner.outcome == .mismatch || runner.outcome == .error ? .yellow : .black)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
                .background(
                    runner.outcome == .mismatch || runner.outcome == .error
                        ? Color.red
                        : (runner.outcome == .match || runner.outcome == .saved
                           ? Color(red: 0, green: 1, blue: 0)
                           : Color.white)
                )
                .overlay(Rectangle().stroke(Color.black, lineWidth: 3))

            if !runner.errorMessage.isEmpty {
                Text(runner.errorMessage)
                    .font(CringeFont.mono(12))
                    .foregroundColor(.red)
                    .textSelection(.enabled)
            }

            ForEach(runner.warnings, id: \.self) { w in
                Text("⚠️ \(w)")
                    .font(CringeFont.comic(12, bold: true))
                    .foregroundColor(.black)
                    .padding(6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.yellow)
                    .overlay(Rectangle().stroke(Color.black, lineWidth: 2))
            }

            // Hash Values with Copy Buttons
            ForEach(runner.hashes) { h in
                HStack(alignment: .center, spacing: 8) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(h.label)\(h.detail.isEmpty ? "" : " (\(h.detail))")")
                            .font(CringeFont.comic(11, bold: true))
                            .foregroundColor(.black)
                        Text(h.value)
                            .font(CringeFont.mono(12))
                            .foregroundColor(.blue)
                            .textSelection(.enabled)
                    }
                    Spacer()
                    Button("COPY 📋") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(h.value, forType: .string)
                        CringeSound.play("Pop", enabled: runner.soundEnabled)
                    }
                    .buttonStyle(.plain)
                    .font(CringeFont.comic(11, bold: true))
                    .foregroundColor(.black)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(Color.cyan)
                    .overlay(Rectangle().stroke(Color.black, lineWidth: 2))
                }
                .padding(8)
                .background(Color.white)
                .overlay(Rectangle().stroke(Color.black, lineWidth: 2))
            }

            if !runner.mismatchedItems.isEmpty {
                detailListBox(title: "💀 MISMATCHED ITEMS", items: runner.mismatchedItems, bg: Color(red: 1, green: 0.82, blue: 0.82))
            }
            if !runner.missingItems.isEmpty {
                detailListBox(title: "👻 MISSING IN COPY", items: runner.missingItems, bg: Color(red: 1, green: 0.96, blue: 0.72))
            }
            if !runner.extraItems.isEmpty {
                detailListBox(title: "👽 EXTRA IN COPY", items: runner.extraItems, bg: Color(red: 0.85, green: 0.95, blue: 1))
            }

            if !runner.rawLog.isEmpty {
                DisclosureGroup("Show Nerd Terminal Output (eww CLI 🤢)", isExpanded: $showRawLog) {
                    Text(runner.rawLog)
                        .font(CringeFont.mono(11))
                        .foregroundColor(Color(red: 0, green: 1, blue: 0))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                        .background(Color.black)
                        .textSelection(.enabled)
                }
                .font(CringeFont.comic(12, bold: true))
                .foregroundColor(.black)
            }
        }
        .padding(12)
        .background(Color.white.opacity(0.93))
        .overlay(Rectangle().stroke(Color.black, lineWidth: 4))
        .shadow(color: .black, radius: 0, x: 5, y: 5)
    }

    private func detailListBox(title: String, items: [String], bg: Color) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(CringeFont.comic(12, bold: true))
                .foregroundColor(.black)
            ForEach(Array(items.enumerated()), id: \.offset) { _, item in
                Text(item)
                    .font(CringeFont.mono(11))
                    .foregroundColor(.black)
                    .textSelection(.enabled)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(8)
        .background(bg)
        .overlay(Rectangle().stroke(Color.black, lineWidth: 2))
    }
}

// MARK: - App Entrypoint

final class CheckFileAppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApplication.shared.setActivationPolicy(.regular)
        NSApplication.shared.activate(ignoringOtherApps: true)
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

@main
struct CheckFileUltraProMaxApp: App {
    @NSApplicationDelegateAdaptor(CheckFileAppDelegate.self) var appDelegate

    var body: some Scene {
        WindowGroup("CheckFile ULTRA PRO MAX 3000™") {
            ContentView()
        }
    }
}
