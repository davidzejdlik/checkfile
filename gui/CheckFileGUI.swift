import AppKit
import Darwin
import Foundation
import SwiftUI
import UniformTypeIdentifiers

// MARK: - Domain Types

enum HashAlgorithm: String, CaseIterable, Identifiable {
    case sha256 = "sha256"
    case blake3 = "blake3"
    case xxh3   = "xxh3"

    var id: String { rawValue }

    var title: String {
        switch self {
        case .sha256: return "SHA-256"
        case .blake3: return "BLAKE3"
        case .xxh3:   return "XXH3-128"
        }
    }

    var caption: String {
        switch self {
        case .sha256: return "Hardware cryptographic · 256-bit"
        case .blake3: return "Multi-core Merkle · 256-bit"
        case .xxh3:   return "Non-cryptographic SIMD · 128-bit"
        }
    }

    var ext: String {
        switch self {
        case .sha256: return ".sha256"
        case .blake3: return ".blake3"
        case .xxh3:   return ".xxh3"
        }
    }

    var manifestFilename: String {
        "checksums\(ext)"
    }
}

enum CheckMode: String, CaseIterable, Identifiable {
    case compare    = "Compare"
    case generate   = "Generate"
    case verifyFile = "Verify"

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
    @Published var bytesText: String = ""
    @Published var speedText: String = ""
    @Published var filesText: String = ""
    @Published var etaText: String = ""
    @Published var statusTitle: String = ""
    @Published var summaryDetail: String = ""
    @Published var statsText: String = ""
    @Published var hashes: [HashDisplayLine] = []
    @Published var warnings: [String] = []
    @Published var mismatchedItems: [String] = []
    @Published var missingItems: [String] = []
    @Published var extraItems: [String] = []
    @Published var rawLog: String = ""
    @Published var errorMessage: String = ""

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
        bytesText = ""
        speedText = ""
        filesText = ""
        etaText = ""
        statusTitle = ""
        summaryDetail = ""
        statsText = ""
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
            statusTitle = "Missing Engine Binary"
            errorMessage = "Could not locate bundled checkfile executable."
            return
        }

        cancelRequested = false
        outcome = .running
        progressFraction = 0.0
        percentText = "0%"
        bytesText = "Starting…"
        speedText = ""
        filesText = ""
        etaText = ""
        statusTitle = isGenerate ? "Generating checksums…" : "Verifying…"
        summaryDetail = ""
        statsText = ""
        hashes = []
        warnings = []
        mismatchedItems = []
        missingItems = []
        extraItems = []
        rawLog = ""
        errorMessage = ""

        let process = Process()
        process.executableURL = binURL
        process.arguments = args

        let stdoutPipe = Pipe()
        process.standardOutput = stdoutPipe

        // Attach a 160-col PTY to stderr so the CLI emits live progress frames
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
                        self.statusTitle = "Cancelled"
                        self.summaryDetail = "Verification stopped by user."
                        return
                    }

                    self.parseFinishedOutput(cleanOut, stderr: cleanErr, exitCode: exitStatus, isGenerate: isGenerate)
                }
            }
        }

        do {
            try process.run()
            if slaveFD >= 0 {
                close(slaveFD)
            }
        } catch {
            if masterFD >= 0 { close(masterFD) }
            if slaveFD >= 0 { close(slaveFD) }
            activeProcess = nil
            outcome = .error
            statusTitle = "Launch Failed"
            errorMessage = error.localizedDescription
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
                etaText = String(p.dropFirst(4))
            }
        }
    }

    private func parseFinishedOutput(_ stdout: String, stderr: String, exitCode: Int32, isGenerate: Bool) {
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
                let msg = line.dropFirst("Warning:".count).trimmingCharacters(in: .whitespaces)
                parsedWarnings.append(msg)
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

        let parsed = Self.splitSummaryLine(summaryLine)
        statsText = parsed.stats

        if exitCode == 0 {
            progressFraction = 1.0
            percentText = "100%"
            outcome = isGenerate ? .saved : .match
            statusTitle = isGenerate ? "Saved" : "Match"
            summaryDetail = parsed.detail.isEmpty
                ? (isGenerate ? "Checksum file created." : "All checksums match.")
                : parsed.detail
        } else if exitCode == 1 {
            progressFraction = 1.0
            outcome = .mismatch
            statusTitle = "Mismatch"
            summaryDetail = parsed.detail.isEmpty ? "Checksums differ." : parsed.detail
        } else {
            outcome = .error
            statusTitle = "Error"
            let errTrim = stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            if errTrim.hasPrefix("Error:") {
                errorMessage = errTrim.dropFirst("Error:".count).trimmingCharacters(in: .whitespaces)
            } else {
                errorMessage = errTrim.isEmpty ? "Exited with status \(exitCode)." : errTrim
            }
        }
    }

    private static func splitSummaryLine(_ raw: String) -> (detail: String, stats: String) {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("✓ ") || s.hasPrefix("✗ ") {
            s = String(s.dropFirst(2))
        }

        var extractedStats = ""
        if s.hasSuffix(")"), let openIdx = s.lastIndex(of: "(") {
            let candidate = String(s[s.index(after: openIdx)..<s.index(before: s.endIndex)])
            if candidate.contains(" in ") || candidate.contains("/s") {
                extractedStats = candidate
                s = String(s[..<openIdx]).trimmingCharacters(in: .whitespaces)
            }
        }

        if let dashRange = s.range(of: " — ") {
            let afterDash = String(s[dashRange.upperBound...]).trimmingCharacters(in: .whitespaces)
            return (afterDash, extractedStats)
        }
        if s.hasPrefix("Saved:") {
            let savedPath = s.dropFirst("Saved:".count).trimmingCharacters(in: .whitespaces)
            return ("Saved to \(savedPath)", extractedStats)
        }
        return (s, extractedStats)
    }
}

// MARK: - Minimal Native Components

private struct PathDropField: View {
    let label: String
    let placeholder: String
    let iconName: String
    let buttonTitle: String
    let trailingLabelActionTitle: String?
    let trailingLabelAction: (() -> Void)?
    @Binding var pathText: String
    @State private var isDropTarget = false

    init(
        label: String,
        placeholder: String,
        iconName: String = "doc",
        buttonTitle: String = "Choose…",
        trailingLabelActionTitle: String? = nil,
        trailingLabelAction: (() -> Void)? = nil,
        pathText: Binding<String>
    ) {
        self.label = label
        self.placeholder = placeholder
        self.iconName = iconName
        self.buttonTitle = buttonTitle
        self.trailingLabelActionTitle = trailingLabelActionTitle
        self.trailingLabelAction = trailingLabelAction
        self._pathText = pathText
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(label)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.secondary)
                Spacer()
                if let title = trailingLabelActionTitle, let action = trailingLabelAction {
                    Button(action: action) {
                        HStack(spacing: 3) {
                            Image(systemName: "arrow.up.arrow.down")
                                .font(.system(size: 10, weight: .medium))
                            Text(title)
                                .font(.system(size: 11, weight: .medium))
                        }
                        .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.borderless)
                }
            }

            HStack(spacing: 8) {
                Image(systemName: iconName)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .frame(width: 14)

                TextField("", text: $pathText, prompt: Text(placeholder))
                    .textFieldStyle(.plain)
                    .font(pathText.isEmpty
                          ? .system(size: 12.5)
                          : .system(size: 12, design: .monospaced))

                if !pathText.isEmpty {
                    Button {
                        pathText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 12))
                            .foregroundStyle(.tertiary)
                    }
                    .buttonStyle(.borderless)
                    .help("Clear")
                }

                Divider()
                    .frame(height: 16)

                Button(buttonTitle) {
                    pickFileOrFolder()
                }
                .buttonStyle(.borderless)
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(.accentColor)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(isDropTarget
                          ? Color.accentColor.opacity(0.06)
                          : Color(nsColor: .controlBackgroundColor))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .strokeBorder(
                        isDropTarget ? Color.accentColor : Color.primary.opacity(0.11),
                        lineWidth: isDropTarget ? 1.5 : 1
                    )
            )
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
                            pathText = u.path
                        }
                    }
                }
                return true
            }
        }
    }

    private func pickFileOrFolder() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = false
        if panel.runModal() == .OK, let url = panel.url {
            pathText = url.path
        }
    }
}

private struct DigestRow: View {
    let line: HashDisplayLine
    @State private var copied = false

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(line.label)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(.secondary)
                    if !line.detail.isEmpty {
                        Text(line.detail)
                            .font(.system(size: 11))
                            .foregroundStyle(.tertiary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                Text(line.value)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(.primary)
                    .textSelection(.enabled)
            }

            Spacer(minLength: 8)

            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(line.value, forType: .string)
                copied = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.2) {
                    copied = false
                }
            } label: {
                Image(systemName: copied ? "checkmark" : "doc.on.doc")
                    .font(.system(size: 11.5))
                    .foregroundColor(copied ? .green : .secondary)
                    .frame(width: 22, height: 22)
            }
            .buttonStyle(.borderless)
            .help("Copy value")
        }
        .padding(.vertical, 6)
    }
}

private struct DiffSection: View {
    let title: String
    let symbol: String
    let tint: Color
    let items: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 5) {
                Image(systemName: symbol)
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(tint)
                Text("\(title) (\(items.count))")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.primary)
            }

            VStack(alignment: .leading, spacing: 3) {
                ForEach(Array(items.enumerated()), id: \.offset) { _, item in
                    Text(item)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(.leading, 16)
        }
        .padding(.top, 4)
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
    @State private var customThreads: Int = 0 // 0 = auto (CPU count)
    @State private var showRawLog: Bool = false

    private let cpuCount = max(1, ProcessInfo.processInfo.activeProcessorCount)

    var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    inputsSection
                    optionsAndActionRow

                    if runner.outcome != .idle {
                        Divider()
                            .padding(.top, 2)
                        resultsSection
                    }
                }
                .padding(20)
            }

            Divider()
            footerBar
        }
        .background(Color(nsColor: .windowBackgroundColor))
        .frame(minWidth: 580, idealWidth: 640, minHeight: 430)
    }

    // MARK: - Header

    private var headerBar: some View {
        HStack(spacing: 12) {
            Picker("Mode", selection: $mode) {
                ForEach(CheckMode.allCases) { m in
                    Text(m.rawValue).tag(m)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(width: 240)
            .onChange(of: mode) { _ in
                if !runner.isRunning {
                    runner.reset()
                }
            }

            Spacer()

            if mode == .verifyFile {
                Text("Auto-detects from file")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            } else {
                Picker("Algorithm", selection: $algo) {
                    ForEach(HashAlgorithm.allCases) { a in
                        Text(a.title).tag(a)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 240)
            }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 12)
    }

    // MARK: - Inputs

    @ViewBuilder
    private var inputsSection: some View {
        switch mode {
        case .compare:
            VStack(alignment: .leading, spacing: 12) {
                PathDropField(
                    label: "Source",
                    placeholder: "Drop a file or folder…",
                    iconName: "doc",
                    pathText: $sourcePath
                )

                PathDropField(
                    label: "Copy or Checksum",
                    placeholder: "Drop copy file/folder, or paste expected hex digest…",
                    iconName: "doc.on.doc",
                    trailingLabelActionTitle: (!sourcePath.isEmpty || !copyPath.isEmpty) ? "Swap" : nil,
                    trailingLabelAction: {
                        let tmp = sourcePath
                        sourcePath = copyPath
                        copyPath = tmp
                    },
                    pathText: $copyPath
                )
            }

        case .generate:
            VStack(alignment: .leading, spacing: 6) {
                PathDropField(
                    label: "Target File or Folder",
                    placeholder: "Drop a file or folder…",
                    iconName: "folder",
                    pathText: $genPath
                )

                if let outputPreview = generatePreviewText {
                    Text(outputPreview)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

        case .verifyFile:
            PathDropField(
                label: "Checksum File",
                placeholder: "Drop a .sha256, .blake3, or .xxh3 manifest…",
                iconName: "checkmark.shield",
                pathText: $checkManifestPath
            )
        }
    }

    private var generatePreviewText: String? {
        let trimmed = genPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        var isDir: ObjCBool = false
        if FileManager.default.fileExists(atPath: trimmed, isDirectory: &isDir), isDir.boolValue {
            let folderName = URL(fileURLWithPath: trimmed).lastPathComponent
            return "Writes \(folderName)/\(algo.manifestFilename)"
        }
        let fileName = URL(fileURLWithPath: trimmed).lastPathComponent
        return "Writes \(fileName)\(algo.ext)"
    }

    // MARK: - Options & Primary Action

    private var optionsAndActionRow: some View {
        HStack(spacing: 14) {
            if mode == .compare || mode == .generate {
                Toggle("Include OS metadata", isOn: $includeJunk)
                    .toggleStyle(.checkbox)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            }

            if mode == .compare {
                Toggle("Force full hash", isOn: $fullHash)
                    .toggleStyle(.checkbox)
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            }

            Menu {
                Button(customThreads == 0 ? "✓ Auto (\(cpuCount) threads)" : "Auto (\(cpuCount) threads)") {
                    customThreads = 0
                }
                Divider()
                ForEach([1, 2, 4, 8, 16, 32], id: \.self) { count in
                    Button(customThreads == count ? "✓ \(count) \(count == 1 ? "thread" : "threads")" : "\(count) \(count == 1 ? "thread" : "threads")") {
                        customThreads = count
                    }
                }
            } label: {
                Text(customThreads == 0 ? "Threads: Auto" : "Threads: \(customThreads)")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            }
            .menuStyle(.borderlessButton)
            .fixedSize()

            Spacer()

            if runner.isRunning {
                Button("Cancel") {
                    runner.cancel()
                }
                .keyboardShortcut(.cancelAction)
            } else {
                Button(primaryActionLabel) {
                    startAction()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.regular)
                .keyboardShortcut(.return, modifiers: [.command])
                .disabled(!canStart)
            }
        }
    }

    private var primaryActionLabel: String {
        switch mode {
        case .compare:    return "Compare"
        case .generate:   return "Generate"
        case .verifyFile: return "Verify"
        }
    }

    private var canStart: Bool {
        switch mode {
        case .compare:
            return !sourcePath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
                   !copyPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .generate:
            return !genPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .verifyFile:
            return !checkManifestPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }

    private func startAction() {
        let jobs = customThreads == 0 ? cpuCount : customThreads
        switch mode {
        case .compare:
            let s = sourcePath.trimmingCharacters(in: .whitespacesAndNewlines)
            let c = copyPath.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !s.isEmpty && !c.isEmpty else { return }
            runner.runCompare(source: s, target: c, algo: algo, includeJunk: includeJunk, fullHash: fullHash, jobs: jobs)
        case .generate:
            let g = genPath.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !g.isEmpty else { return }
            runner.runGenerate(target: g, algo: algo, includeJunk: includeJunk, jobs: jobs)
        case .verifyFile:
            let m = checkManifestPath.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !m.isEmpty else { return }
            runner.runVerifyManifest(manifest: m, jobs: jobs)
        }
    }

    // MARK: - Progress & Results

    @ViewBuilder
    private var resultsSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            if runner.outcome == .running {
                VStack(alignment: .leading, spacing: 6) {
                    ProgressView(value: runner.progressFraction)
                        .progressViewStyle(.linear)

                    HStack(spacing: 8) {
                        HStack(spacing: 6) {
                            Text(runner.percentText)
                                .font(.system(size: 12, weight: .medium).monospacedDigit())
                            if !runner.bytesText.isEmpty {
                                Text("·")
                                    .foregroundStyle(.tertiary)
                                Text(runner.bytesText)
                                    .monospacedDigit()
                            }
                            if !runner.filesText.isEmpty {
                                Text("·")
                                    .foregroundStyle(.tertiary)
                                Text(runner.filesText)
                                    .monospacedDigit()
                            }
                        }
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)

                        Spacer()

                        HStack(spacing: 6) {
                            if !runner.speedText.isEmpty {
                                Text(runner.speedText)
                                    .font(.system(size: 11.5, weight: .medium).monospacedDigit())
                                    .foregroundStyle(.primary)
                            }
                            if !runner.etaText.isEmpty {
                                Text("ETA \(runner.etaText)")
                                    .font(.system(size: 11.5).monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            } else {
                statusHeaderRow

                if !runner.errorMessage.isEmpty {
                    Text(runner.errorMessage)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(.red)
                        .textSelection(.enabled)
                }

                ForEach(runner.warnings, id: \.self) { warning in
                    HStack(spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 11))
                            .foregroundColor(.orange)
                        Text(warning)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                }

                if !runner.hashes.isEmpty {
                    VStack(spacing: 0) {
                        ForEach(Array(runner.hashes.enumerated()), id: \.element.id) { idx, h in
                            if idx > 0 {
                                Divider()
                            }
                            DigestRow(line: h)
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 2)
                    .background(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .fill(Color(nsColor: .controlBackgroundColor))
                    )
                }

                if !runner.mismatchedItems.isEmpty {
                    DiffSection(title: "Mismatched", symbol: "xmark.circle", tint: .red, items: runner.mismatchedItems)
                }
                if !runner.missingItems.isEmpty {
                    DiffSection(title: "Missing in copy", symbol: "minus.circle", tint: .orange, items: runner.missingItems)
                }
                if !runner.extraItems.isEmpty {
                    DiffSection(title: "Extra in copy", symbol: "plus.circle", tint: .secondary, items: runner.extraItems)
                }

                if !runner.rawLog.isEmpty {
                    DisclosureGroup("Raw output", isExpanded: $showRawLog) {
                        Text(runner.rawLog)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(8)
                            .background(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(Color(nsColor: .controlBackgroundColor))
                            )
                            .textSelection(.enabled)
                    }
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.secondary)
                }
            }
        }
    }

    private var statusHeaderRow: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: statusSymbolName)
                .font(.system(size: 14, weight: .semibold))
                .foregroundColor(statusColor)

            Text(runner.statusTitle)
                .font(.system(size: 14, weight: .semibold))
                .foregroundStyle(.primary)

            if !runner.summaryDetail.isEmpty {
                Text(runner.summaryDetail)
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            Spacer(minLength: 8)

            if !runner.statsText.isEmpty {
                Text(runner.statsText)
                    .font(.system(size: 11.5).monospacedDigit())
                    .foregroundStyle(.tertiary)
            }
        }
    }

    private var statusSymbolName: String {
        switch runner.outcome {
        case .match, .saved: return "checkmark.circle.fill"
        case .mismatch:      return "xmark.circle.fill"
        case .error:         return "exclamationmark.triangle.fill"
        case .cancelled:     return "minus.circle.fill"
        default:             return "circle"
        }
    }

    private var statusColor: Color {
        switch runner.outcome {
        case .match, .saved: return .green
        case .mismatch:      return .red
        case .error:         return .orange
        default:             return .secondary
        }
    }

    // MARK: - Footer

    private var footerBar: some View {
        HStack {
            Text("checkfile 1.3.0")
                .font(.system(size: 11).monospacedDigit())
                .foregroundStyle(.tertiary)
            Spacer()
            Text(mode == .verifyFile ? "Supports .sha256, .blake3, and .xxh3 manifests" : "\(algo.title) · \(algo.caption)")
                .font(.system(size: 11))
                .foregroundStyle(.tertiary)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 8)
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
struct CheckFileApp: App {
    @NSApplicationDelegateAdaptor(CheckFileAppDelegate.self) var appDelegate

    var body: some Scene {
        Window("CheckFile", id: "main") {
            ContentView()
        }
        .defaultSize(width: 640, height: 480)
    }
}
