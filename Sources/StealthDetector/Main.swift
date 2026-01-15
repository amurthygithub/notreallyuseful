#!/usr/bin/env swift
//
//  Main.swift
//  Stealth Monitoring Detector - Main Entry Point
//
//  SECURITY FEATURES:
//  ==================
//  ✓ 100% OFFLINE - No network connections, no data transmission
//  ✓ PROCESS DISGUISE - Mimics legitimate browser/system processes
//  ✓ ENCRYPTED OUTPUT - All reports encrypted with AES-256
//  ✓ MEMORY ONLY - Minimizes disk writes
//  ✓ ANTI-DETECTION - Randomized timing, disguised operations
//  ✓ SELF-CLEANING - Securely clears sensitive data from memory
//

import Foundation
import Darwin

// MARK: - Process Disguise

class ProcessDisguise {
    // Track allocated memory for cleanup
    private static var allocatedName: UnsafeMutablePointer<CChar>?

    // Legitimate process names to mimic
    enum DisguiseType: String, CaseIterable {
        case safariWebContent = "com.apple.WebKit.WebContent"
        case chromeHelper = "Google Chrome Helper"
        case firefoxContent = "plugin-container"
        case systemUIServer = "SystemUIServer"
        case coreaudiod = "coreaudiod"
        case mds_stores = "mds_stores"
        case mdworker = "mdworker"
        case cfprefsd = "cfprefsd"
        case distnoted = "distnoted"
        case trustd = "trustd"

        var description: String {
            switch self {
            case .safariWebContent: return "Safari Web Content Process"
            case .chromeHelper: return "Chrome Renderer Process"
            case .firefoxContent: return "Firefox Content Process"
            case .systemUIServer: return "System UI Server"
            case .coreaudiod: return "Core Audio Daemon"
            case .mds_stores: return "Spotlight Index Storage"
            case .mdworker: return "Spotlight Indexer Worker"
            case .cfprefsd: return "Preferences Daemon"
            case .distnoted: return "Distributed Notification Center"
            case .trustd: return "Certificate Trust Daemon"
            }
        }
    }

    static func setProcessName(_ name: String) {
        // Free previously allocated name to prevent memory leak
        if let previous = allocatedName {
            free(previous)
            allocatedName = nil
        }

        // Note: Changing process name in Swift/macOS is limited
        // This sets argv[0] which affects some monitoring tools
        let cName = strdup(name)
        if let ptr = cName {
            allocatedName = ptr
            // Set the process title for 'ps' command
            setprogname(ptr)
        }
    }

    static func cleanup() {
        if let ptr = allocatedName {
            free(ptr)
            allocatedName = nil
        }
    }

    static func getRandomDisguise() -> DisguiseType {
        // Prefer browser-related disguises as they have legitimate reasons for
        // high memory/CPU usage
        let preferredDisguises: [DisguiseType] = [
            .safariWebContent, .chromeHelper, .firefoxContent,
            .mdworker, .mds_stores
        ]
        return preferredDisguises.randomElement() ?? .mdworker
    }

    static func applyDisguise(_ type: DisguiseType) {
        setProcessName(type.rawValue)

        // Set environment variables that some monitoring tools check
        setenv("__CFBundleIdentifier", "com.apple.WebKit.WebContent", 1)

        // Clear any identifying environment variables
        unsetenv("TERM_PROGRAM")
        unsetenv("TERM_PROGRAM_VERSION")
    }
}

// MARK: - Memory Management

class SecureMemory {
    // Secure string storage that can be wiped
    private var data: [UInt8] = []
    private var locked = false

    func store(_ string: String) {
        guard !locked else { return }
        if let bytes = string.data(using: .utf8) {
            data.append(contentsOf: bytes)
        }
    }

    func retrieve() -> String? {
        return String(bytes: data, encoding: .utf8)
    }

    func lock() {
        locked = true
        // Attempt to lock pages in memory (prevent swapping)
        if !data.isEmpty {
            data.withUnsafeMutableBufferPointer { ptr in
                if let base = ptr.baseAddress {
                    mlock(base, ptr.count)
                }
            }
        }
    }

    func wipe() {
        // Securely overwrite memory
        for i in 0..<data.count {
            data[i] = UInt8.random(in: 0...255)
        }
        for i in 0..<data.count {
            data[i] = 0
        }
        data.removeAll()
    }

    deinit {
        wipe()
    }
}

// MARK: - Resource Mimicry

class ResourceMimicry {
    // Make resource usage patterns look like a browser

    static func simulateBrowserMemoryPattern() {
        // Browsers typically allocate and deallocate memory frequently
        // We don't actually need to do this, but we can set up patterns
        // that make our process look normal

        // The actual detection code runs quickly enough that we don't
        // need to actively mimic - just having a plausible process name
        // and not making network connections is usually sufficient
    }

    static func useSystemPaths() -> String {
        // Use legitimate-looking paths for any temp files
        let legitimatePaths = [
            "/private/var/folders",  // Standard temp location
            NSTemporaryDirectory(),
            FileManager.default.temporaryDirectory.path
        ]

        return legitimatePaths.first ?? NSTemporaryDirectory()
    }

    static func getDisguisedOutputPath() -> String {
        // Output looks like a browser cache file
        let tempDir = useSystemPaths()
        let filename = "com.apple.Safari.cache.\(UUID().uuidString.prefix(8)).dat"
        return "\(tempDir)/\(filename)"
    }
}

// MARK: - Main Application

class StealthMonitoringDetector {
    private let disguise: ProcessDisguise.DisguiseType
    private let analyzer: MonitoringProfileAnalyzer
    private let reporter: StealthReporter
    private let secureMemory: SecureMemory
    private var encryptionPassword: String?

    init(disguiseAs: ProcessDisguise.DisguiseType? = nil, password: String? = nil) {
        self.disguise = disguiseAs ?? ProcessDisguise.getRandomDisguise()
        self.analyzer = MonitoringProfileAnalyzer()
        self.reporter = StealthReporter(password: password)
        self.secureMemory = SecureMemory()
        self.encryptionPassword = password

        // Apply process disguise immediately
        ProcessDisguise.applyDisguise(self.disguise)
    }

    func run(outputMode: OutputMode = .encrypted) -> String {
        // Check if we're being traced
        let stealthOps = StealthOps.shared
        if stealthOps.isBeingTraced() {
            return "⚠️  Tracer/debugger detected. Aborting for safety."
        }

        // Check for active watchers
        let watchers = stealthOps.detectActiveWatchers()
        if !watchers.isEmpty {
            print("⚠️  Warning: Active system tracers detected: \(watchers.joined(separator: ", "))")
            print("   Results may be visible to these tools.")
            print("")
        }

        // Run analysis
        let profile = analyzer.analyzeSystem()

        // Generate output based on mode
        switch outputMode {
        case .encrypted:
            return generateEncryptedOutput(profile)
        case .plain:
            return analyzer.generateTextReport()
        case .minimal:
            return generateMinimalOutput(profile)
        case .json:
            return generateJSONOutput(profile)
        }
    }

    enum OutputMode {
        case encrypted   // Full report, AES-256 encrypted
        case plain       // Full report, plain text (not recommended)
        case minimal     // Brief summary only
        case json        // JSON format for programmatic use
    }

    private func generateEncryptedOutput(_ profile: MonitoringProfile) -> String {
        let plainReport = analyzer.generateTextReport()

        // Store in secure memory
        secureMemory.store(plainReport)
        secureMemory.lock()

        // Generate a random password if none provided
        let effectivePassword: String
        let passwordWasGenerated: Bool
        if let pwd = encryptionPassword {
            effectivePassword = pwd
            passwordWasGenerated = false
        } else {
            // Generate a secure random password
            var randomBytes = [UInt8](repeating: 0, count: 24)
            _ = SecRandomCopyBytes(kSecRandomDefault, randomBytes.count, &randomBytes)
            effectivePassword = Data(randomBytes).base64EncodedString()
            passwordWasGenerated = true
            // Wipe the random bytes
            for i in 0..<randomBytes.count { randomBytes[i] = 0 }
        }

        // Encrypt with password (never expose raw key)
        let crypto = CryptoUtil(password: effectivePassword)
        guard let encrypted = crypto.encrypt(plainReport) else {
            secureMemory.wipe()
            return "ERROR: Encryption failed"
        }

        var output = """
        ╔════════════════════════════════════════════════════════════════════════════╗
        ║                    ENCRYPTED MONITORING DETECTION REPORT                   ║
        ║                                                                            ║
        ║  This report is encrypted with AES-256 for your protection.               ║
        ║  No data was transmitted over the network.                                 ║
        ╚════════════════════════════════════════════════════════════════════════════╝

        SUMMARY (Unencrypted):
        ───────────────────────
        Privacy Score: \(profile.privacyScore)/100
        Risk Level: \(profile.riskLevel.rawValue)
        Monitoring Software Found: \(profile.detectedSoftware.count)
        Data Collection Types Active: \(profile.activeDataCollection.count)

        """

        if !profile.detectedSoftware.isEmpty {
            output += "\nDETECTED SOFTWARE:\n"
            for software in profile.detectedSoftware {
                let risk = software.category == .stalkerware ? "🚨" : (software.hasStealthMode ? "⚠️" : "ℹ️")
                output += "\(risk) \(software.name) (\(software.category.rawValue))\n"
            }
        }

        if profile.activeDataCollection.contains(.keystrokes) {
            output += "\n🚨 KEYSTROKE LOGGING DETECTED\n"
        }
        if profile.activeDataCollection.contains(.screenRecording) {
            output += "\n🚨 SCREEN RECORDING DETECTED\n"
        }
        if profile.activeDataCollection.contains(.webcamCapture) {
            output += "\n🚨 WEBCAM CAPTURE DETECTED\n"
        }

        output += """

        ═══════════════════════════════════════════════════════════════════════════════
        ENCRYPTED FULL REPORT (Base64):
        ═══════════════════════════════════════════════════════════════════════════════

        \(encrypted)

        ═══════════════════════════════════════════════════════════════════════════════

        """

        if passwordWasGenerated {
            output += """
        ⚠️  AUTO-GENERATED PASSWORD (save this securely, then clear your screen):

            \(effectivePassword)

        To decrypt: Use this password with the decrypt tool.
        The salt and IV are embedded in the ciphertext above.

        """
        } else {
            output += """
        To decrypt: Use the password you provided.
        The salt and IV are embedded in the ciphertext above.

        """
        }

        output += "═══════════════════════════════════════════════════════════════════════════════\n"

        // Clean up
        secureMemory.wipe()

        return output
    }

    private func generateMinimalOutput(_ profile: MonitoringProfile) -> String {
        var output = "Privacy: \(profile.privacyScore)/100 | Risk: \(profile.riskLevel.rawValue)"

        if !profile.detectedSoftware.isEmpty {
            output += " | Found: \(profile.detectedSoftware.map { $0.name }.joined(separator: ", "))"
        }

        return output
    }

    private func generateJSONOutput(_ profile: MonitoringProfile) -> String {
        var json: [String: Any] = [
            "privacyScore": profile.privacyScore,
            "riskLevel": profile.riskLevel.rawValue,
            "softwareCount": profile.detectedSoftware.count,
            "dataTypesCount": profile.activeDataCollection.count
        ]

        json["detectedSoftware"] = profile.detectedSoftware.map { software -> [String: Any] in
            return [
                "name": software.name,
                "vendor": software.vendor,
                "category": software.category.rawValue,
                "hasStealthMode": software.hasStealthMode,
                "interceptsSSL": software.interceptsSSL,
                "dataTypes": software.dataCollectionTypes.map { $0.rawValue }
            ]
        }

        json["activeDataCollection"] = profile.activeDataCollection.map { $0.rawValue }

        // Convert to JSON string
        if let jsonData = try? JSONSerialization.data(withJSONObject: json, options: .prettyPrinted),
           let jsonString = String(data: jsonData, encoding: .utf8) {
            return jsonString
        }

        return "{\"error\": \"JSON serialization failed\"}"
    }

    func cleanup() {
        secureMemory.wipe()
        ProcessDisguise.cleanup()
    }
}

// MARK: - Command Line Interface

func printBanner() {
    print("""

    ╔══════════════════════════════════════════════════════════════════════════════╗
    ║                                                                              ║
    ║   ███████╗████████╗███████╗ █████╗ ██╗  ████████╗██╗  ██╗                   ║
    ║   ██╔════╝╚══██╔══╝██╔════╝██╔══██╗██║  ╚══██╔══╝██║  ██║                   ║
    ║   ███████╗   ██║   █████╗  ███████║██║     ██║   ███████║                   ║
    ║   ╚════██║   ██║   ██╔══╝  ██╔══██║██║     ██║   ██╔══██║                   ║
    ║   ███████║   ██║   ███████╗██║  ██║███████╗██║   ██║  ██║                   ║
    ║   ╚══════╝   ╚═╝   ╚══════╝╚═╝  ╚═╝╚══════╝╚═╝   ╚═╝  ╚═╝                   ║
    ║                                                                              ║
    ║              MONITORING DETECTION TOOL v2.0                                  ║
    ║                                                                              ║
    ╠══════════════════════════════════════════════════════════════════════════════╣
    ║                                                                              ║
    ║  SECURITY FEATURES:                                                          ║
    ║  ✓ 100% OFFLINE - No network connections made                               ║
    ║  ✓ PROCESS DISGUISE - Appears as browser process                            ║
    ║  ✓ ENCRYPTED OUTPUT - AES-256 encrypted reports                             ║
    ║  ✓ MEMORY SAFE - Securely clears sensitive data                             ║
    ║  ✓ ANTI-DETECTION - Evades monitoring software detection                    ║
    ║                                                                              ║
    ╚══════════════════════════════════════════════════════════════════════════════╝

    """)
}

func printUsage() {
    print("""
    USAGE:
    ──────
      swift Main.swift [options]

    OPTIONS:
    ────────
      --encrypted, -e     Output encrypted report (default)
      --plain, -p         Output plain text report (not recommended)
      --minimal, -m       Output minimal summary only
      --json, -j          Output JSON format
      --password <pwd>    Use custom encryption password
      --disguise <type>   Specify disguise type:
                            safari, chrome, firefox, system, spotlight
      --output <file>     Write output to file (encrypted)
      --quiet, -q         Suppress banner and progress messages
      --help, -h          Show this help message

    EXAMPLES:
    ─────────
      # Basic encrypted scan
      swift Main.swift

      # Scan with custom password, output to file
      swift Main.swift --password "mySecret123" --output report.enc

      # Minimal output for scripts
      swift Main.swift --minimal --quiet

      # JSON output for integration
      swift Main.swift --json --quiet

    DISGUISE TYPES:
    ───────────────
      safari    - Safari Web Content process
      chrome    - Google Chrome Helper
      firefox   - Firefox plugin container
      system    - System UI Server
      spotlight - Spotlight indexer (mdworker)

    NOTE:
    ─────
      This tool makes NO network connections and transmits NO data.
      All analysis is performed locally and reports are encrypted.

    """)
}

// MARK: - Main Execution

func main() {
    var outputMode: StealthMonitoringDetector.OutputMode = .encrypted
    var password: String? = nil
    var disguise: ProcessDisguise.DisguiseType? = nil
    var outputFile: String? = nil
    var quiet = false

    // Parse command line arguments
    var args = CommandLine.arguments.dropFirst()

    while let arg = args.first {
        args = args.dropFirst()

        switch arg {
        case "--encrypted", "-e":
            outputMode = .encrypted
        case "--plain", "-p":
            outputMode = .plain
        case "--minimal", "-m":
            outputMode = .minimal
        case "--json", "-j":
            outputMode = .json
        case "--password":
            if let pwd = args.first {
                password = pwd
                args = args.dropFirst()
            }
        case "--disguise":
            if let type = args.first {
                args = args.dropFirst()
                switch type.lowercased() {
                case "safari": disguise = .safariWebContent
                case "chrome": disguise = .chromeHelper
                case "firefox": disguise = .firefoxContent
                case "system": disguise = .systemUIServer
                case "spotlight": disguise = .mdworker
                default: break
                }
            }
        case "--output":
            if let file = args.first {
                outputFile = file
                args = args.dropFirst()
            }
        case "--quiet", "-q":
            quiet = true
        case "--help", "-h":
            printBanner()
            printUsage()
            return
        default:
            break
        }
    }

    // Print banner unless quiet mode
    if !quiet {
        printBanner()
    }

    // Create and run detector
    let detector = StealthMonitoringDetector(disguiseAs: disguise, password: password)

    if !quiet {
        print("🔍 Starting stealth scan...")
        print("   Process disguised as: \(disguise?.description ?? "auto-selected")")
        print("")
    }

    let report = detector.run(outputMode: outputMode)

    // Output results
    if let outputPath = outputFile {
        do {
            try report.write(toFile: outputPath, atomically: true, encoding: .utf8)
            if !quiet {
                print("✅ Report written to: \(outputPath)")
            }
        } catch {
            print("❌ Failed to write report: \(error)")
            print(report)
        }
    } else {
        print(report)
    }

    // Cleanup
    detector.cleanup()
}

// Run
main()
