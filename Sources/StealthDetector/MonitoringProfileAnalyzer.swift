//
//  MonitoringProfileAnalyzer.swift
//  Builds a complete monitoring profile showing what data is being collected
//
//  IMPORTANT: This tool operates 100% OFFLINE
//  - No network connections are made
//  - No data is transmitted anywhere
//  - All analysis happens locally
//  - All reports are stored locally with encryption
//

import Foundation

// MARK: - Monitoring Profile

struct MonitoringProfile {
    var detectedSoftware: [MonitoringSoftwareProfile] = []
    var activeDataCollection: Set<DataCollectionType> = []
    var riskLevel: RiskLevel = .unknown
    var privacyScore: Int = 100  // 100 = full privacy, 0 = no privacy
    var recommendations: [String] = []

    enum RiskLevel: String {
        case critical = "CRITICAL"
        case high = "HIGH"
        case medium = "MEDIUM"
        case low = "LOW"
        case minimal = "MINIMAL"
        case unknown = "UNKNOWN"
    }
}

// MARK: - Detailed Finding

struct DetailedFinding {
    let software: MonitoringSoftwareProfile?
    let detectionMethod: String
    let evidence: String
    let dataBeingCollected: [DataCollectionType]
    let transmissionInfo: String
    let removalDifficulty: String
    let immediateRisk: String
}

// MARK: - Profile Analyzer

class MonitoringProfileAnalyzer {
    private let stealthOps = StealthOps.shared
    private var findings: [DetailedFinding] = []
    private var profile = MonitoringProfile()

    // MARK: - Main Analysis (100% Offline)

    func analyzeSystem() -> MonitoringProfile {
        // Security check - ensure we're not being watched
        if stealthOps.isBeingTraced() {
            print("⚠️  Warning: Debugger/tracer detected. Results may be compromised.")
        }

        // Run all scans
        scanRunningProcesses()
        scanFileSystem()
        scanLaunchItems()
        scanKernelExtensions()
        scanSystemProfiles()
        scanPrivacyPermissions()
        scanNetworkListeners()
        scanBrowserExtensionFolders()

        // Calculate overall profile
        calculatePrivacyScore()
        generateRecommendations()

        return profile
    }

    // MARK: - Process Scanning

    private func scanRunningProcesses() {
        stealthOps.randomDelay()

        guard let output = stealthOps.stealthExec("/bin/ps", args: ["-eo", "pid,comm,args"]) else {
            return
        }

        let lines = output.components(separatedBy: "\n")

        for line in lines {
            let parts = line.trimmingCharacters(in: .whitespaces).split(separator: " ", maxSplits: 2)
            guard parts.count >= 2 else { continue }

            let processName = String(parts[1])
            let fullCommand = parts.count > 2 ? String(parts[2]) : processName

            // Check against database
            let matches = findSoftwareByProcess(processName)
            for match in matches {
                addFinding(
                    software: match,
                    method: "Running Process",
                    evidence: "Process: \(processName)\nCommand: \(fullCommand)"
                )
            }

            // Check for suspicious patterns
            checkSuspiciousProcess(processName, fullCommand: fullCommand)
        }
    }

    private func checkSuspiciousProcess(_ name: String, fullCommand: String) {
        let suspiciousPatterns = [
            ("keylog", "Potential keylogger"),
            ("keystroke", "Keystroke capture"),
            ("screenrecord", "Screen recording"),
            ("screencap", "Screen capture"),
            ("capture", "Data capture"),
            ("sniff", "Network/data sniffing"),
            ("monitor", "Activity monitoring"),
            ("tracker", "Activity tracking"),
            ("spy", "Spyware"),
            ("stealth", "Stealth software"),
            ("hidden", "Hidden software"),
            ("logger", "Data logging"),
            ("watcher", "Activity watching"),
            ("recorder", "Recording software"),
            ("grabber", "Data grabbing")
        ]

        let lowerName = name.lowercased()
        let lowerCommand = fullCommand.lowercased()

        for (pattern, description) in suspiciousPatterns {
            if lowerName.contains(pattern) || lowerCommand.contains(pattern) {
                findings.append(DetailedFinding(
                    software: nil,
                    detectionMethod: "Suspicious Process Pattern",
                    evidence: "Process '\(name)' matches pattern: \(description)",
                    dataBeingCollected: inferDataTypesFromPattern(pattern),
                    transmissionInfo: "Unknown - manual investigation required",
                    removalDifficulty: "Unknown",
                    immediateRisk: "Investigate immediately"
                ))
            }
        }
    }

    private func inferDataTypesFromPattern(_ pattern: String) -> [DataCollectionType] {
        switch pattern {
        case "keylog", "keystroke", "logger":
            return [.keystrokes, .passwordCapture]
        case "screenrecord", "screencap", "recorder":
            return [.screenshots, .screenRecording]
        case "sniff":
            return [.networkTraffic, .clipboardContent]
        case "webcam", "camera":
            return [.webcamCapture]
        case "mic", "audio":
            return [.microphoneRecording, .audioCapture]
        default:
            return [.applicationUsage]
        }
    }

    // MARK: - File System Scanning

    private func scanFileSystem() {
        stealthOps.randomDelay()

        let fm = FileManager.default

        for software in monitoringSoftwareDatabase {
            for path in software.filePaths {
                let expandedPath = NSString(string: path).expandingTildeInPath
                if fm.fileExists(atPath: expandedPath) {
                    addFinding(
                        software: software,
                        method: "File System",
                        evidence: "Found at: \(expandedPath)"
                    )
                }
            }
        }

        // Scan for hidden directories in suspicious locations
        scanHiddenPaths()
    }

    private func scanHiddenPaths() {
        let suspiciousBasePaths = [
            "/Library/Application Support",
            "/Library",
            "/var/tmp",
            "/private/var",
            "/tmp",
            "/usr/local/lib",
            "/opt",
            NSHomeDirectory() + "/Library/Application Support",
            NSHomeDirectory() + "/Library"
        ]

        let fm = FileManager.default

        for basePath in suspiciousBasePaths {
            guard let contents = try? fm.contentsOfDirectory(atPath: basePath) else {
                continue
            }

            for item in contents {
                // Check for hidden items (starting with .)
                if item.hasPrefix(".") && item != ".DS_Store" && item != ".localized" && item != ".Trash" {
                    let fullPath = basePath + "/" + item
                    var isDir: ObjCBool = false
                    if fm.fileExists(atPath: fullPath, isDirectory: &isDir) && isDir.boolValue {
                        // Check if it matches known spyware
                        let matches = findSoftwareByPath(fullPath)
                        if !matches.isEmpty {
                            for match in matches {
                                addFinding(
                                    software: match,
                                    method: "Hidden Directory",
                                    evidence: "Hidden path: \(fullPath)"
                                )
                            }
                        } else {
                            // Unknown hidden directory - flag for review
                            findings.append(DetailedFinding(
                                software: nil,
                                detectionMethod: "Hidden Directory",
                                evidence: "Unknown hidden directory: \(fullPath)",
                                dataBeingCollected: [],
                                transmissionInfo: "Unknown - investigate manually",
                                removalDifficulty: "Unknown",
                                immediateRisk: "Review contents of this directory"
                            ))
                        }
                    }
                }
            }
        }
    }

    // MARK: - Launch Items Scanning

    private func scanLaunchItems() {
        stealthOps.randomDelay()

        let launchPaths = [
            ("/Library/LaunchAgents", "System Launch Agent"),
            ("/Library/LaunchDaemons", "System Launch Daemon"),
            (NSHomeDirectory() + "/Library/LaunchAgents", "User Launch Agent"),
            ("/System/Library/LaunchAgents", "Apple Launch Agent"),
            ("/System/Library/LaunchDaemons", "Apple Launch Daemon")
        ]

        let fm = FileManager.default

        for (path, type) in launchPaths {
            guard let files = try? fm.contentsOfDirectory(atPath: path) else {
                continue
            }

            for file in files {
                let fullPath = path + "/" + file

                // Check against known software
                for software in monitoringSoftwareDatabase {
                    for pattern in software.launchAgentPatterns {
                        if file.lowercased().contains(pattern.lowercased()) {
                            addFinding(
                                software: software,
                                method: type,
                                evidence: "Launch item: \(file)\nPath: \(fullPath)"
                            )
                        }
                    }

                    for bundleId in software.bundleIdentifiers {
                        if file.lowercased().contains(bundleId.lowercased()) {
                            addFinding(
                                software: software,
                                method: type,
                                evidence: "Bundle ID match: \(file)\nPath: \(fullPath)"
                            )
                        }
                    }
                }

                // Check for suspicious patterns in non-Apple items
                if !file.hasPrefix("com.apple.") {
                    checkSuspiciousLaunchItem(file, path: fullPath, type: type)
                }
            }
        }
    }

    private func checkSuspiciousLaunchItem(_ filename: String, path: String, type: String) {
        let suspiciousPatterns = [
            ("com.apple.update", "Fake Apple updater"),
            ("com.system.service", "Fake system service"),
            ("com.helper.", "Generic helper (investigate)"),
            ("service.plist", "Generic service"),
            (".hidden", "Hidden service"),
            ("agent.plist", "Generic agent"),
            ("daemon.plist", "Generic daemon"),
            ("com.sync.", "Sync service (may be spyware)"),
            ("com.update.", "Update service (verify legitimacy)")
        ]

        let lower = filename.lowercased()

        for (pattern, description) in suspiciousPatterns {
            if lower.contains(pattern.lowercased()) {
                findings.append(DetailedFinding(
                    software: nil,
                    detectionMethod: "Suspicious \(type)",
                    evidence: "\(description)\nFile: \(filename)\nPath: \(path)",
                    dataBeingCollected: [],
                    transmissionInfo: "Unknown",
                    removalDifficulty: "Remove plist and associated files",
                    immediateRisk: "Verify legitimacy of this launch item"
                ))
            }
        }

        // Read plist contents for program path and analyze
        if let contents = stealthOps.stealthReadFile(path) {
            if contents.contains("RunAtLoad") && contents.contains("true") {
                // Check what program it runs - flag if it's in a hidden location
                if contents.contains("/var/tmp/") ||
                   contents.contains("/private/var/") ||
                   contents.contains("/.") {
                    findings.append(DetailedFinding(
                        software: nil,
                        detectionMethod: "Suspicious Launch Item Program",
                        evidence: "Launch item runs program from hidden/temp location\nFile: \(filename)",
                        dataBeingCollected: [],
                        transmissionInfo: "Unknown",
                        removalDifficulty: "Remove plist and associated binary",
                        immediateRisk: "High - hidden program location is suspicious"
                    ))
                }
            }
        }
    }

    // MARK: - Kernel Extensions

    private func scanKernelExtensions() {
        stealthOps.randomDelay()

        // Check for loaded kernel extensions
        if let output = stealthOps.stealthExec("/usr/sbin/kextstat", args: ["-l"]) {
            let lines = output.components(separatedBy: "\n")

            for line in lines {
                // Check against known monitoring software that uses kexts
                for software in monitoringSoftwareDatabase where software.requiresKernelExtension {
                    for bundleId in software.bundleIdentifiers {
                        if line.lowercased().contains(bundleId.lowercased()) {
                            addFinding(
                                software: software,
                                method: "Kernel Extension",
                                evidence: "Kext loaded: \(line.trimmingCharacters(in: .whitespaces))"
                            )
                        }
                    }
                }
            }
        }

        // Check for system extensions (newer macOS)
        if let output = stealthOps.stealthExec("/usr/bin/systemextensionsctl", args: ["list"]) {
            let lines = output.components(separatedBy: "\n")

            for line in lines {
                if line.contains("network_extension") || line.contains("endpoint_security") {
                    // These can intercept network traffic or monitor file system
                    for software in monitoringSoftwareDatabase {
                        for bundleId in software.bundleIdentifiers {
                            if line.lowercased().contains(bundleId.lowercased().replacingOccurrences(of: ".agent", with: "")) {
                                addFinding(
                                    software: software,
                                    method: "System Extension",
                                    evidence: "Extension: \(line.trimmingCharacters(in: .whitespaces))"
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - System Profiles (MDM)

    private func scanSystemProfiles() {
        stealthOps.randomDelay()

        // Check for MDM enrollment
        if let output = stealthOps.stealthExec("/usr/bin/profiles", args: ["status", "-type", "enrollment"]) {
            if output.contains("MDM enrollment: Yes") || output.contains("Enrolled via DEP: Yes") {
                profile.recommendations.append(
                    "⚠️  This device is enrolled in MDM (Mobile Device Management). " +
                    "Your organization can install software, change settings, and track device location remotely."
                )

                findings.append(DetailedFinding(
                    software: nil,
                    detectionMethod: "MDM Enrollment",
                    evidence: output.trimmingCharacters(in: .whitespacesAndNewlines),
                    dataBeingCollected: [.installedSoftware, .systemInfo, .gpsLocation, .loginActivity],
                    transmissionInfo: "Data sent to MDM server",
                    removalDifficulty: "Requires admin/organization approval",
                    immediateRisk: "Organization has extensive device control"
                ))
            }
        }

        // List configuration profiles
        if let output = stealthOps.stealthExec("/usr/bin/profiles", args: ["list"]) {
            if output.contains("attribute") || output.contains("profileIdentifier") {
                findings.append(DetailedFinding(
                    software: nil,
                    detectionMethod: "Configuration Profiles",
                    evidence: "Configuration profiles installed. Run: profiles list -verbose",
                    dataBeingCollected: [.systemInfo, .securityEvents],
                    transmissionInfo: "Varies by profile",
                    removalDifficulty: "May require admin password",
                    immediateRisk: "Profiles may restrict device functionality"
                ))
            }
        }
    }

    // MARK: - Privacy Permissions

    private func scanPrivacyPermissions() {
        stealthOps.randomDelay()

        // We can't directly read TCC.db without root, but we can check what apps have requested permissions
        // by looking at the permission prompts in system preferences

        // Check for apps with accessibility access (can monitor keystrokes, control UI)
        let accessibilityApps = getAppsWithPermission("accessibility")

        // Check for apps with screen recording
        let screenRecordingApps = getAppsWithPermission("screen-capture")

        // Check for apps with input monitoring
        let inputMonitoringApps = getAppsWithPermission("listen-event")

        // Check for apps with full disk access
        let fullDiskApps = getAppsWithPermission("full-disk-access")

        // Map permissions to data collection types and check against known software
        for app in accessibilityApps {
            if let match = findSoftwareByAppName(app) {
                if !profile.detectedSoftware.contains(where: { $0.name == match.name }) {
                    addFinding(
                        software: match,
                        method: "Accessibility Permission",
                        evidence: "App '\(app)' has accessibility access"
                    )
                }
            }
        }

        // Add general warning about sensitive permissions
        if !accessibilityApps.isEmpty || !screenRecordingApps.isEmpty || !inputMonitoringApps.isEmpty {
            findings.append(DetailedFinding(
                software: nil,
                detectionMethod: "Privacy Permissions",
                evidence: """
                    Apps with sensitive permissions detected:
                    - Accessibility: \(accessibilityApps.joined(separator: ", "))
                    - Screen Recording: \(screenRecordingApps.joined(separator: ", "))
                    - Input Monitoring: \(inputMonitoringApps.joined(separator: ", "))
                    - Full Disk Access: \(fullDiskApps.joined(separator: ", "))

                    Review in: System Preferences → Security & Privacy → Privacy
                    """,
                dataBeingCollected: [.keystrokes, .screenshots, .screenRecording, .applicationUsage],
                transmissionInfo: "Depends on individual app",
                removalDifficulty: "Revoke in System Preferences",
                immediateRisk: "These permissions allow extensive monitoring"
            ))
        }
    }

    private func getAppsWithPermission(_ permissionType: String) -> [String] {
        // Try to detect apps with permissions using sqlite3 on TCC.db
        // Note: This requires Full Disk Access on modern macOS
        var apps: [String] = []

        let tccPaths = [
            "/Library/Application Support/com.apple.TCC/TCC.db",
            NSHomeDirectory() + "/Library/Application Support/com.apple.TCC/TCC.db"
        ]

        let serviceMap: [String: String] = [
            "accessibility": "kTCCServiceAccessibility",
            "screen-capture": "kTCCServiceScreenCapture",
            "listen-event": "kTCCServiceListenEvent",
            "full-disk-access": "kTCCServiceSystemPolicyAllFiles"
        ]

        guard let service = serviceMap[permissionType] else {
            return []
        }

        for dbPath in tccPaths {
            // Try to query the TCC database
            if let output = stealthOps.stealthExec("/usr/bin/sqlite3", args: [
                dbPath,
                "SELECT client FROM access WHERE service='\(service)' AND allowed=1;"
            ]) {
                let clients = output.components(separatedBy: "\n")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                apps.append(contentsOf: clients)
            }
        }

        return apps
    }

    private func findSoftwareByAppName(_ name: String) -> MonitoringSoftwareProfile? {
        let lower = name.lowercased()
        return monitoringSoftwareDatabase.first { profile in
            profile.name.lowercased().contains(lower) ||
            profile.processNames.contains { $0.lowercased().contains(lower) }
        }
    }

    // MARK: - Network Listeners (Local check only - no connections made)

    private func scanNetworkListeners() {
        stealthOps.randomDelay()

        // Check what's listening on network ports (local check, no network traffic)
        if let output = stealthOps.stealthExec("/usr/sbin/lsof", args: ["-i", "-P", "-n"]) {
            let lines = output.components(separatedBy: "\n")

            for line in lines {
                let lower = line.lowercased()

                // Check against known monitoring software
                for software in monitoringSoftwareDatabase {
                    for processName in software.processNames {
                        if lower.contains(processName.lowercased()) {
                            if !profile.detectedSoftware.contains(where: { $0.name == software.name }) {
                                addFinding(
                                    software: software,
                                    method: "Network Activity",
                                    evidence: "Network connection: \(line.trimmingCharacters(in: .whitespaces))"
                                )
                            }
                        }
                    }

                    // Also check network endpoints
                    for endpoint in software.networkEndpoints {
                        let endpointClean = endpoint.replacingOccurrences(of: "*.", with: "")
                        if lower.contains(endpointClean.lowercased()) {
                            addFinding(
                                software: software,
                                method: "Network Endpoint",
                                evidence: "Connection to known endpoint: \(line.trimmingCharacters(in: .whitespaces))"
                            )
                        }
                    }
                }
            }
        }
    }

    // MARK: - Browser Extensions

    private func scanBrowserExtensionFolders() {
        stealthOps.randomDelay()

        let home = NSHomeDirectory()
        let fm = FileManager.default

        // Chrome extensions
        let chromeExtPath = home + "/Library/Application Support/Google/Chrome/Default/Extensions"
        if let extensions = try? fm.contentsOfDirectory(atPath: chromeExtPath) {
            for extId in extensions {
                // Could look up extension IDs against known monitoring extensions
                // For now, just count them
                if extensions.count > 10 {
                    findings.append(DetailedFinding(
                        software: nil,
                        detectionMethod: "Browser Extensions",
                        evidence: "Found \(extensions.count) Chrome extensions.\nManually review at chrome://extensions",
                        dataBeingCollected: [.browserHistory, .browserSearches, .webFormData],
                        transmissionInfo: "Varies by extension",
                        removalDifficulty: "Remove via Chrome settings",
                        immediateRisk: "Extensions can monitor all browsing activity"
                    ))
                    break
                }
            }
        }

        // Similar checks for Firefox, Safari, Edge...
    }

    // MARK: - Helper Functions

    private func addFinding(software: MonitoringSoftwareProfile, method: String, evidence: String) {
        // Avoid duplicates
        if profile.detectedSoftware.contains(where: { $0.name == software.name }) {
            return
        }

        profile.detectedSoftware.append(software)

        // Add all data types this software collects
        for dataType in software.dataCollectionTypes {
            profile.activeDataCollection.insert(dataType)
        }

        let transmissionInfo: String
        switch software.transmissionMethod {
        case .cloudRealtime:
            transmissionInfo = "Data is transmitted in real-time to: \(software.networkEndpoints.first ?? "cloud servers")"
        case .cloudPeriodic:
            transmissionInfo = "Data is periodically synced to cloud servers"
        case .localServer:
            transmissionInfo = "Data is sent to a local/on-premise server"
        case .covert:
            transmissionInfo = "⚠️  Data is transmitted through covert channels - difficult to block"
        case .localOnly:
            transmissionInfo = "Data is stored locally only"
        case .p2p:
            transmissionInfo = "Data is transmitted peer-to-peer"
        case .emailReports:
            transmissionInfo = "Reports are sent via email"
        }

        let removalDifficulty: String
        if software.canBeRemovedByUser {
            removalDifficulty = "Can be removed by user via Applications folder or System Preferences"
        } else if software.requiresKernelExtension {
            removalDifficulty = "DIFFICULT - Requires admin access and may need Safe Mode to fully remove"
        } else {
            removalDifficulty = "Requires admin access to remove. May persist after uninstall."
        }

        let immediateRisk: String
        if software.category == .stalkerware || software.category == .commercialSpyware {
            immediateRisk = "🚨 HIGH RISK - This is stalkerware/spyware. Document evidence before removal. Consider contacting authorities."
        } else if software.hasStealthMode {
            immediateRisk = "⚠️  Software has stealth mode - may be running without your knowledge"
        } else if software.category == .employeeMonitoring && !software.legalInWorkplace {
            immediateRisk = "Review your employment agreement. This monitoring may be undisclosed."
        } else {
            immediateRisk = "Review if this software should be on your device"
        }

        findings.append(DetailedFinding(
            software: software,
            detectionMethod: method,
            evidence: evidence,
            dataBeingCollected: software.dataCollectionTypes,
            transmissionInfo: transmissionInfo,
            removalDifficulty: removalDifficulty,
            immediateRisk: immediateRisk
        ))
    }

    // MARK: - Profile Calculation

    private func calculatePrivacyScore() {
        var score = 100

        // Deduct points based on data being collected
        let criticalTypes: Set<DataCollectionType> = [.keystrokes, .passwordCapture, .bankingData, .webcamCapture, .microphoneRecording]
        let highTypes: Set<DataCollectionType> = [.screenRecording, .screenshots, .emailContent, .chatMessages, .sslInspection]
        let mediumTypes: Set<DataCollectionType> = [.browserHistory, .clipboardContent, .fileTransfers, .gpsLocation]

        for dataType in profile.activeDataCollection {
            if criticalTypes.contains(dataType) {
                score -= 15
            } else if highTypes.contains(dataType) {
                score -= 10
            } else if mediumTypes.contains(dataType) {
                score -= 5
            } else {
                score -= 2
            }
        }

        // Additional deductions for spyware
        for software in profile.detectedSoftware {
            if software.category == .stalkerware || software.category == .commercialSpyware {
                score -= 20
            }
            if software.hasStealthMode && software.visibilityLevel == .invisible {
                score -= 10
            }
            if software.interceptsSSL {
                score -= 10
            }
        }

        profile.privacyScore = max(0, score)

        // Determine risk level
        if profile.privacyScore <= 20 {
            profile.riskLevel = .critical
        } else if profile.privacyScore <= 40 {
            profile.riskLevel = .high
        } else if profile.privacyScore <= 60 {
            profile.riskLevel = .medium
        } else if profile.privacyScore <= 80 {
            profile.riskLevel = .low
        } else {
            profile.riskLevel = .minimal
        }
    }

    private func generateRecommendations() {
        // Spyware detected
        let spyware = profile.detectedSoftware.filter { $0.category == .stalkerware || $0.category == .commercialSpyware }
        if !spyware.isEmpty {
            profile.recommendations.append(
                "🚨 CRITICAL: Stalkerware/spyware detected (\(spyware.map { $0.name }.joined(separator: ", "))). " +
                "This software may have been installed without your consent. " +
                "Document findings before removal. Consider contacting law enforcement if you suspect stalking."
            )
        }

        // SSL interception
        let sslInterceptors = profile.detectedSoftware.filter { $0.interceptsSSL }
        if !sslInterceptors.isEmpty {
            profile.recommendations.append(
                "⚠️  SSL/TLS interception detected. Your encrypted traffic may be being inspected. " +
                "Sensitive data like passwords and banking info could be captured. " +
                "Software: \(sslInterceptors.map { $0.name }.joined(separator: ", "))"
            )
        }

        // Keystroke logging
        if profile.activeDataCollection.contains(.keystrokes) {
            profile.recommendations.append(
                "⚠️  Keystroke logging detected. Everything you type, including passwords, may be recorded."
            )
        }

        // Screen recording
        if profile.activeDataCollection.contains(.screenRecording) {
            profile.recommendations.append(
                "⚠️  Screen recording is active. Your entire screen activity is being captured."
            )
        }

        // Camera/mic access
        if profile.activeDataCollection.contains(.webcamCapture) || profile.activeDataCollection.contains(.microphoneRecording) {
            profile.recommendations.append(
                "⚠️  Camera/microphone monitoring detected. Consider covering your webcam."
            )
        }

        // Work device recommendations
        let enterpriseSoftware = profile.detectedSoftware.filter { $0.category == .enterpriseMDM || $0.category == .employeeMonitoring }
        if !enterpriseSoftware.isEmpty {
            profile.recommendations.append(
                "ℹ️  Enterprise monitoring detected. If this is a work device, this may be expected. " +
                "Check your employment agreement for monitoring disclosure. " +
                "Consider using personal devices for private activities."
            )
        }

        // General recommendations
        profile.recommendations.append(
            "ℹ️  Review System Preferences → Security & Privacy → Privacy to see app permissions"
        )

        profile.recommendations.append(
            "ℹ️  Consider using tools like KnockKnock, LuLu, and OverSight from Objective-See for ongoing protection"
        )
    }

    // MARK: - Report Generation

    func getFindings() -> [DetailedFinding] {
        return findings
    }

    func generateTextReport() -> String {
        var report = """
        ╔══════════════════════════════════════════════════════════════════════╗
        ║                    MONITORING PROFILE REPORT                         ║
        ║                                                                      ║
        ║  Generated: \(ISO8601DateFormatter().string(from: Date()).padding(toLength: 25, withPad: " ", startingAt: 0))                     ║
        ║  This report was generated 100% offline - no data was transmitted   ║
        ╚══════════════════════════════════════════════════════════════════════╝

        """

        // Overall Assessment
        report += "\n═══ OVERALL ASSESSMENT ═══\n\n"
        report += "Privacy Score: \(profile.privacyScore)/100\n"
        report += "Risk Level: \(profile.riskLevel.rawValue)\n"
        report += "Monitoring Software Found: \(profile.detectedSoftware.count)\n"
        report += "Data Types Being Collected: \(profile.activeDataCollection.count)\n"

        // Data Being Collected
        if !profile.activeDataCollection.isEmpty {
            report += "\n═══ DATA BEING COLLECTED ═══\n\n"
            report += "The following types of data may be captured by detected monitoring software:\n\n"

            let grouped = Dictionary(grouping: Array(profile.activeDataCollection)) { dataType -> String in
                switch dataType {
                case .keystrokes, .mouseActivity, .clipboardContent:
                    return "🖱️  Input Monitoring"
                case .screenshots, .screenRecording, .webcamCapture:
                    return "📸 Visual Capture"
                case .microphoneRecording, .audioCapture:
                    return "🎙️  Audio Capture"
                case .applicationUsage, .activeWindowTitles, .applicationLaunches, .documentAccess:
                    return "📱 Application Activity"
                case .browserHistory, .browserSearches, .webFormData:
                    return "🌐 Web Activity"
                case .emailContent, .emailMetadata, .chatMessages, .socialMedia:
                    return "💬 Communications"
                case .fileTransfers, .fileModifications, .cloudStorage, .usbActivity, .printActivity:
                    return "📁 File Activity"
                case .networkTraffic, .networkConnections, .bandwidthUsage, .vpnDetection:
                    return "🌐 Network"
                case .gpsLocation, .wifiLocation, .ipAddress:
                    return "📍 Location"
                case .installedSoftware, .systemInfo, .securityEvents, .loginActivity:
                    return "🖥️  System"
                case .idleTime, .productivityScores, .projectTracking, .attendanceTracking:
                    return "📊 Productivity"
                case .passwordCapture, .bankingData, .sslInspection, .remoteControl, .silentInstall:
                    return "🚨 High-Risk"
                }
            }

            for (category, types) in grouped.sorted(by: { $0.key < $1.key }) {
                report += "\(category):\n"
                for type in types {
                    report += "  • \(type.rawValue)\n"
                }
                report += "\n"
            }
        }

        // Detected Software Details
        if !profile.detectedSoftware.isEmpty {
            report += "\n═══ DETECTED SOFTWARE ═══\n"

            for software in profile.detectedSoftware {
                report += "\n┌─────────────────────────────────────────────────────────────────────┐\n"
                report += "│ \(software.name.padding(toLength: 67, withPad: " ", startingAt: 0)) │\n"
                report += "├─────────────────────────────────────────────────────────────────────┤\n"
                report += "│ Category: \(software.category.rawValue.padding(toLength: 57, withPad: " ", startingAt: 0)) │\n"
                report += "│ Vendor: \(software.vendor.padding(toLength: 59, withPad: " ", startingAt: 0)) │\n"
                report += "│ Visibility: \((software.visibilityLevel.rawValue).padding(toLength: 55, withPad: " ", startingAt: 0)) │\n"
                report += "│ Has Stealth Mode: \((software.hasStealthMode ? "YES" : "No").padding(toLength: 49, withPad: " ", startingAt: 0)) │\n"
                report += "│ Intercepts SSL: \((software.interceptsSSL ? "YES ⚠️" : "No").padding(toLength: 51, withPad: " ", startingAt: 0)) │\n"
                report += "│ Removable by User: \((software.canBeRemovedByUser ? "Yes" : "NO").padding(toLength: 48, withPad: " ", startingAt: 0)) │\n"
                report += "└─────────────────────────────────────────────────────────────────────┘\n"
                report += "\n  Description: \(software.description)\n"
                report += "\n  Data Collected (\(software.dataCollectionTypes.count) types):\n"
                for dataType in software.dataCollectionTypes.prefix(10) {
                    report += "    • \(dataType.rawValue)\n"
                }
                if software.dataCollectionTypes.count > 10 {
                    report += "    ... and \(software.dataCollectionTypes.count - 10) more\n"
                }
                report += "\n"
            }
        }

        // Detailed Findings
        report += "\n═══ DETAILED FINDINGS ═══\n"

        for (index, finding) in findings.enumerated() {
            report += "\n[\(index + 1)] \(finding.detectionMethod)\n"
            report += "    Evidence: \(finding.evidence.replacingOccurrences(of: "\n", with: "\n             "))\n"
            if !finding.dataBeingCollected.isEmpty {
                report += "    Data Collected: \(finding.dataBeingCollected.map { $0.rawValue }.joined(separator: ", "))\n"
            }
            report += "    Transmission: \(finding.transmissionInfo)\n"
            report += "    Removal: \(finding.removalDifficulty)\n"
            report += "    Risk: \(finding.immediateRisk)\n"
        }

        // Recommendations
        if !profile.recommendations.isEmpty {
            report += "\n═══ RECOMMENDATIONS ═══\n\n"
            for rec in profile.recommendations {
                report += "\(rec)\n\n"
            }
        }

        report += "\n═══════════════════════════════════════════════════════════════════════\n"
        report += "                         END OF REPORT                                 \n"
        report += "═══════════════════════════════════════════════════════════════════════\n"

        return report
    }
}
