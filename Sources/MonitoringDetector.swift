#!/usr/bin/env swift
//
//  MonitoringDetector.swift
//  A macOS utility to detect monitoring/surveillance software
//
//  This is a defensive security tool to help users identify
//  potentially unwanted monitoring software on their systems.
//

import Foundation

// MARK: - Detection Result Types

struct DetectionResult {
    let category: String
    let name: String
    let details: String
    let severity: Severity
    let path: String?

    enum Severity: String {
        case high = "🔴 HIGH"
        case medium = "🟡 MEDIUM"
        case low = "🟢 LOW"
        case info = "ℹ️  INFO"
    }
}

// MARK: - Known Monitoring Software Database

struct KnownMonitoringSoftware {
    let name: String
    let bundleIdentifiers: [String]
    let processNames: [String]
    let filePaths: [String]
    let description: String
    let isLegitimate: Bool  // Some are legitimate parental control / enterprise tools
}

let knownMonitoringSoftware: [KnownMonitoringSoftware] = [
    // Employee Monitoring
    KnownMonitoringSoftware(
        name: "Hubstaff",
        bundleIdentifiers: ["com.hubstaff.desktop"],
        processNames: ["Hubstaff", "hubstaff"],
        filePaths: ["/Applications/Hubstaff.app"],
        description: "Employee time tracking and monitoring",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "Time Doctor",
        bundleIdentifiers: ["com.timedoctor.desktop"],
        processNames: ["Time Doctor", "timedoctor"],
        filePaths: ["/Applications/Time Doctor.app", "/Applications/Time Doctor 2.app"],
        description: "Employee time tracking with screenshots",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "ActivTrak",
        bundleIdentifiers: ["com.activtrak.agent"],
        processNames: ["ActivTrak", "activtrak", "svchostd"],
        filePaths: ["/Library/Application Support/ActivTrak"],
        description: "Employee monitoring and productivity tracking",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "Teramind",
        bundleIdentifiers: ["com.teramind.agent"],
        processNames: ["teramind", "tmAgent"],
        filePaths: ["/Library/Application Support/Teramind"],
        description: "Enterprise employee monitoring",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "Veriato (Spector)",
        bundleIdentifiers: ["com.veriato.cerebral"],
        processNames: ["veriato", "spector"],
        filePaths: ["/Library/Application Support/Veriato"],
        description: "Employee monitoring software",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "DeskTime",
        bundleIdentifiers: ["com.desktime.desktop"],
        processNames: ["DeskTime", "desktime"],
        filePaths: ["/Applications/DeskTime.app"],
        description: "Time tracking and productivity monitoring",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "Controlio",
        bundleIdentifiers: ["com.controlio.agent"],
        processNames: ["controlio"],
        filePaths: ["/Library/Application Support/Controlio"],
        description: "Employee monitoring software",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "InterGuard",
        bundleIdentifiers: ["com.interguard.agent"],
        processNames: ["interguard", "igagent"],
        filePaths: ["/Library/Application Support/InterGuard"],
        description: "Employee monitoring and DLP",
        isLegitimate: true
    ),

    // Parental Control
    KnownMonitoringSoftware(
        name: "Qustodio",
        bundleIdentifiers: ["com.qustodio.qustodioapp"],
        processNames: ["Qustodio", "qustodio", "QustodioAgent"],
        filePaths: ["/Applications/Qustodio.app", "/Library/Application Support/Qustodio"],
        description: "Parental control software",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "Net Nanny",
        bundleIdentifiers: ["com.netnanny.client"],
        processNames: ["Net Nanny", "netnanny"],
        filePaths: ["/Applications/Net Nanny.app"],
        description: "Parental control and web filtering",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "Bark",
        bundleIdentifiers: ["com.bark.desktop"],
        processNames: ["Bark", "bark"],
        filePaths: ["/Applications/Bark.app"],
        description: "Parental monitoring for online activity",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "Norton Family",
        bundleIdentifiers: ["com.symantec.nortonfamily"],
        processNames: ["Norton Family", "nortonfamily"],
        filePaths: ["/Applications/Norton Family.app"],
        description: "Parental control software",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "Kaspersky Safe Kids",
        bundleIdentifiers: ["com.kaspersky.ksk"],
        processNames: ["Kaspersky Safe Kids", "ksk"],
        filePaths: ["/Applications/Kaspersky Safe Kids.app"],
        description: "Parental control software",
        isLegitimate: true
    ),

    // Potentially Unwanted/Spyware
    KnownMonitoringSoftware(
        name: "mSpy",
        bundleIdentifiers: ["com.mspy.agent"],
        processNames: ["mspy", "mspyagent", "msservice"],
        filePaths: ["/Library/Application Support/.mspy", "/var/tmp/.ms"],
        description: "Commercial spyware - often installed without consent",
        isLegitimate: false
    ),
    KnownMonitoringSoftware(
        name: "FlexiSpy",
        bundleIdentifiers: ["com.yourapp.service"],
        processNames: ["flexispy", "syncservice", "fsservice"],
        filePaths: ["/Library/.flexispy", "/var/tmp/.fservice"],
        description: "Commercial spyware - often installed without consent",
        isLegitimate: false
    ),
    KnownMonitoringSoftware(
        name: "Hoverwatch",
        bundleIdentifiers: ["com.hoverwatch.agent"],
        processNames: ["hoverwatch", "hwservice"],
        filePaths: ["/Library/Application Support/.hw"],
        description: "Commercial spyware",
        isLegitimate: false
    ),
    KnownMonitoringSoftware(
        name: "Cocospy",
        bundleIdentifiers: ["com.cocospy.service"],
        processNames: ["cocospy", "ccservice"],
        filePaths: ["/Library/.cocospy", "/var/tmp/.ccs"],
        description: "Commercial spyware",
        isLegitimate: false
    ),
    KnownMonitoringSoftware(
        name: "Spyic",
        bundleIdentifiers: ["com.spyic.agent"],
        processNames: ["spyic", "spyicservice"],
        filePaths: ["/Library/.spyic"],
        description: "Commercial spyware",
        isLegitimate: false
    ),
    KnownMonitoringSoftware(
        name: "XNSPY",
        bundleIdentifiers: ["com.xnspy.service"],
        processNames: ["xnspy", "xnservice"],
        filePaths: ["/Library/.xnspy", "/var/tmp/.xns"],
        description: "Commercial spyware",
        isLegitimate: false
    ),
    KnownMonitoringSoftware(
        name: "Spyera",
        bundleIdentifiers: ["com.spyera.agent"],
        processNames: ["spyera", "seragent"],
        filePaths: ["/Library/.spyera"],
        description: "Commercial spyware",
        isLegitimate: false
    ),
    KnownMonitoringSoftware(
        name: "pcTattletale",
        bundleIdentifiers: ["com.pctattletale.agent"],
        processNames: ["pctattletale", "tattletale"],
        filePaths: ["/Library/Application Support/pcTattletale"],
        description: "Monitoring software often used without consent",
        isLegitimate: false
    ),
    KnownMonitoringSoftware(
        name: "WebWatcher",
        bundleIdentifiers: ["com.webwatcher.agent"],
        processNames: ["webwatcher", "wwagent"],
        filePaths: ["/Library/Application Support/WebWatcher"],
        description: "Monitoring software",
        isLegitimate: false
    ),
    KnownMonitoringSoftware(
        name: "KidLogger",
        bundleIdentifiers: ["com.kidlogger.agent"],
        processNames: ["kidlogger", "klservice"],
        filePaths: ["/Library/Application Support/KidLogger"],
        description: "Keylogger disguised as parental control",
        isLegitimate: false
    ),

    // Remote Access Tools (can be misused)
    KnownMonitoringSoftware(
        name: "TeamViewer (Hidden)",
        bundleIdentifiers: ["com.teamviewer.teamviewer.host"],
        processNames: ["TeamViewer_Service", "teamviewerd"],
        filePaths: ["/Library/Application Support/TeamViewer"],
        description: "Remote access tool - check if you installed it",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "AnyDesk",
        bundleIdentifiers: ["com.philandro.anydesk"],
        processNames: ["AnyDesk", "anydesk"],
        filePaths: ["/Applications/AnyDesk.app"],
        description: "Remote access tool - verify if legitimate",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "LogMeIn",
        bundleIdentifiers: ["com.logmein.logmein"],
        processNames: ["LogMeIn", "logmein"],
        filePaths: ["/Applications/LogMeIn.app", "/Library/Application Support/LogMeIn"],
        description: "Remote access tool",
        isLegitimate: true
    ),

    // Screen Recording
    KnownMonitoringSoftware(
        name: "ScreenWatch",
        bundleIdentifiers: ["com.screenwatch.agent"],
        processNames: ["screenwatch", "swagent"],
        filePaths: ["/Library/Application Support/ScreenWatch"],
        description: "Screen recording software",
        isLegitimate: false
    ),

    // Enterprise MDM (Mobile Device Management)
    KnownMonitoringSoftware(
        name: "Jamf Pro",
        bundleIdentifiers: ["com.jamfsoftware.jamf", "com.jamf.management.jamfAAD"],
        processNames: ["jamf", "JamfAgent", "JamfDaemon"],
        filePaths: ["/usr/local/jamf", "/Library/Application Support/JAMF"],
        description: "Enterprise device management",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "Kandji",
        bundleIdentifiers: ["io.kandji.KandjiAgent"],
        processNames: ["Kandji", "kandji-agent"],
        filePaths: ["/Library/Kandji"],
        description: "Enterprise device management",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "Mosyle",
        bundleIdentifiers: ["com.mosyle.agent"],
        processNames: ["Mosyle", "mosyle"],
        filePaths: ["/Library/Application Support/Mosyle"],
        description: "Enterprise device management",
        isLegitimate: true
    ),
    KnownMonitoringSoftware(
        name: "Hexnode",
        bundleIdentifiers: ["com.hexnode.mdm"],
        processNames: ["Hexnode", "hexnode"],
        filePaths: ["/Library/Application Support/Hexnode"],
        description: "Enterprise MDM",
        isLegitimate: true
    ),
]

// MARK: - Suspicious Indicators

let suspiciousProcessPatterns = [
    "keylog", "keystroke", "screenrecord", "screencap", "spy", "monitor",
    "track", "sniff", "capture", "stealth", "hidden", "invisible",
    "logger", "watcher", "recorder", "grabber"
]

let suspiciousLaunchAgentPatterns = [
    "com.apple.update",  // Fake Apple service
    "com.system.service",  // Fake system service
    "com.helper.agent",
    "com.service.daemon",
    ".hidden",
    "agent.plist",
    "update.plist"
]

// MARK: - Scanner Classes

class ProcessScanner {
    func getRunningProcesses() -> [(pid: Int32, name: String, path: String?)] {
        var processes: [(Int32, String, String?)] = []

        let task = Process()
        task.launchPath = "/bin/ps"
        task.arguments = ["-eo", "pid,comm"]

        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = FileHandle.nullDevice

        do {
            try task.run()
            task.waitUntilExit()

            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            if let output = String(data: data, encoding: .utf8) {
                let lines = output.components(separatedBy: "\n")
                for line in lines.dropFirst() {  // Skip header
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    let parts = trimmed.split(separator: " ", maxSplits: 1)
                    if parts.count >= 2, let pid = Int32(parts[0]) {
                        let name = String(parts[1])
                        processes.append((pid, name, nil))
                    }
                }
            }
        } catch {
            print("Error getting processes: \(error)")
        }

        return processes
    }

    func scanForKnownSoftware() -> [DetectionResult] {
        var results: [DetectionResult] = []
        let processes = getRunningProcesses()
        let processNames = Set(processes.map { $0.name.lowercased() })

        for software in knownMonitoringSoftware {
            for processName in software.processNames {
                if processNames.contains(processName.lowercased()) {
                    let severity: DetectionResult.Severity = software.isLegitimate ? .medium : .high
                    results.append(DetectionResult(
                        category: "Running Process",
                        name: software.name,
                        details: "\(software.description)\nProcess: \(processName)",
                        severity: severity,
                        path: nil
                    ))
                    break
                }
            }
        }

        return results
    }

    func scanForSuspiciousProcesses() -> [DetectionResult] {
        var results: [DetectionResult] = []
        let processes = getRunningProcesses()

        for process in processes {
            let lowerName = process.name.lowercased()
            for pattern in suspiciousProcessPatterns {
                if lowerName.contains(pattern) {
                    results.append(DetectionResult(
                        category: "Suspicious Process",
                        name: process.name,
                        details: "Process name contains suspicious keyword: '\(pattern)'\nPID: \(process.pid)",
                        severity: .medium,
                        path: nil
                    ))
                    break
                }
            }
        }

        return results
    }
}

class FileSystemScanner {
    let fileManager = FileManager.default

    func scanKnownPaths() -> [DetectionResult] {
        var results: [DetectionResult] = []

        for software in knownMonitoringSoftware {
            for path in software.filePaths {
                let expandedPath = NSString(string: path).expandingTildeInPath
                if fileManager.fileExists(atPath: expandedPath) {
                    let severity: DetectionResult.Severity = software.isLegitimate ? .medium : .high
                    results.append(DetectionResult(
                        category: "Installed Software",
                        name: software.name,
                        details: software.description,
                        severity: severity,
                        path: expandedPath
                    ))
                    break
                }
            }
        }

        return results
    }

    func scanLaunchAgents() -> [DetectionResult] {
        var results: [DetectionResult] = []

        let launchPaths = [
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
            NSHomeDirectory() + "/Library/LaunchAgents",
            "/System/Library/LaunchAgents",
            "/System/Library/LaunchDaemons"
        ]

        for launchPath in launchPaths {
            guard let files = try? fileManager.contentsOfDirectory(atPath: launchPath) else {
                continue
            }

            for file in files {
                let fullPath = launchPath + "/" + file

                // Check against known monitoring software
                for software in knownMonitoringSoftware {
                    for bundleId in software.bundleIdentifiers {
                        if file.lowercased().contains(bundleId.lowercased()) {
                            let severity: DetectionResult.Severity = software.isLegitimate ? .medium : .high
                            results.append(DetectionResult(
                                category: "Launch Agent/Daemon",
                                name: software.name,
                                details: "\(software.description)\nFile: \(file)",
                                severity: severity,
                                path: fullPath
                            ))
                        }
                    }
                }

                // Check for suspicious patterns
                let lowerFile = file.lowercased()
                for pattern in suspiciousLaunchAgentPatterns {
                    if lowerFile.contains(pattern.lowercased()) && !lowerFile.hasPrefix("com.apple.") {
                        results.append(DetectionResult(
                            category: "Suspicious Launch Agent",
                            name: file,
                            details: "Launch agent matches suspicious pattern: '\(pattern)'",
                            severity: .medium,
                            path: fullPath
                        ))
                        break
                    }
                }
            }
        }

        return results
    }

    func scanHiddenFiles() -> [DetectionResult] {
        var results: [DetectionResult] = []

        let suspiciousPaths = [
            "/Library/Application Support",
            "/var/tmp",
            "/tmp",
            "/usr/local/lib",
            NSHomeDirectory() + "/Library/Application Support"
        ]

        for basePath in suspiciousPaths {
            guard let files = try? fileManager.contentsOfDirectory(atPath: basePath) else {
                continue
            }

            for file in files {
                if file.hasPrefix(".") && file != ".DS_Store" && file != ".localized" {
                    let fullPath = basePath + "/" + file
                    var isDir: ObjCBool = false
                    if fileManager.fileExists(atPath: fullPath, isDirectory: &isDir) && isDir.boolValue {
                        results.append(DetectionResult(
                            category: "Hidden Directory",
                            name: file,
                            details: "Hidden directory found - may be used by monitoring software",
                            severity: .low,
                            path: fullPath
                        ))
                    }
                }
            }
        }

        return results
    }
}

class PermissionScanner {
    func checkTCCDatabase() -> [DetectionResult] {
        var results: [DetectionResult] = []

        // Check for apps with accessibility permissions
        let tccPaths = [
            "/Library/Application Support/com.apple.TCC/TCC.db",
            NSHomeDirectory() + "/Library/Application Support/com.apple.TCC/TCC.db"
        ]

        results.append(DetectionResult(
            category: "Permission Check",
            name: "TCC Database",
            details: "To check app permissions manually:\n" +
                     "1. System Preferences → Security & Privacy → Privacy\n" +
                     "2. Review: Accessibility, Screen Recording, Input Monitoring\n" +
                     "3. Look for unfamiliar apps with these permissions",
            severity: .info,
            path: nil
        ))

        return results
    }

    func checkSystemExtensions() -> [DetectionResult] {
        var results: [DetectionResult] = []

        let task = Process()
        task.launchPath = "/usr/bin/systemextensionsctl"
        task.arguments = ["list"]

        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = FileHandle.nullDevice

        do {
            try task.run()
            task.waitUntilExit()

            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            if let output = String(data: data, encoding: .utf8) {
                let lines = output.components(separatedBy: "\n")
                for line in lines {
                    // Check for network extensions (often used by monitoring software)
                    if line.contains("com.apple.system_extension.network_extension") ||
                       line.contains("com.apple.system_extension.endpoint_security") {
                        results.append(DetectionResult(
                            category: "System Extension",
                            name: "Network/Security Extension",
                            details: "System extension detected:\n\(line.trimmingCharacters(in: .whitespaces))",
                            severity: .info,
                            path: nil
                        ))
                    }
                }
            }
        } catch {
            // systemextensionsctl may not be available
        }

        return results
    }
}

class NetworkScanner {
    func scanListeningPorts() -> [DetectionResult] {
        var results: [DetectionResult] = []

        let task = Process()
        task.launchPath = "/usr/sbin/lsof"
        task.arguments = ["-i", "-P", "-n"]

        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = FileHandle.nullDevice

        do {
            try task.run()
            task.waitUntilExit()

            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            if let output = String(data: data, encoding: .utf8) {
                let lines = output.components(separatedBy: "\n")

                for line in lines {
                    let lowerLine = line.lowercased()

                    // Check for known monitoring software network activity
                    for software in knownMonitoringSoftware {
                        for processName in software.processNames {
                            if lowerLine.contains(processName.lowercased()) {
                                results.append(DetectionResult(
                                    category: "Network Activity",
                                    name: software.name,
                                    details: "Network connection detected:\n\(line)",
                                    severity: software.isLegitimate ? .medium : .high,
                                    path: nil
                                ))
                            }
                        }
                    }
                }
            }
        } catch {
            // lsof may require permissions
        }

        return results
    }
}

class BrowserExtensionScanner {
    let fileManager = FileManager.default

    func scanExtensions() -> [DetectionResult] {
        var results: [DetectionResult] = []
        let home = NSHomeDirectory()

        // Chrome extensions
        let chromeExtPath = home + "/Library/Application Support/Google/Chrome/Default/Extensions"
        if let extensions = try? fileManager.contentsOfDirectory(atPath: chromeExtPath) {
            results.append(DetectionResult(
                category: "Browser Extensions",
                name: "Chrome Extensions",
                details: "Found \(extensions.count) Chrome extensions.\nManually review at: chrome://extensions\nLook for unfamiliar extensions with broad permissions.",
                severity: .info,
                path: chromeExtPath
            ))
        }

        // Safari extensions
        let safariExtPath = home + "/Library/Safari/Extensions"
        if fileManager.fileExists(atPath: safariExtPath) {
            results.append(DetectionResult(
                category: "Browser Extensions",
                name: "Safari Extensions",
                details: "Review Safari extensions in Safari → Preferences → Extensions",
                severity: .info,
                path: safariExtPath
            ))
        }

        // Firefox extensions
        let firefoxPath = home + "/Library/Application Support/Firefox/Profiles"
        if fileManager.fileExists(atPath: firefoxPath) {
            results.append(DetectionResult(
                category: "Browser Extensions",
                name: "Firefox Extensions",
                details: "Review Firefox extensions at about:addons",
                severity: .info,
                path: firefoxPath
            ))
        }

        return results
    }
}

class MDMScanner {
    func checkMDMEnrollment() -> [DetectionResult] {
        var results: [DetectionResult] = []

        // Check for MDM profiles
        let task = Process()
        task.launchPath = "/usr/bin/profiles"
        task.arguments = ["list"]

        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = FileHandle.nullDevice

        do {
            try task.run()
            task.waitUntilExit()

            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            if let output = String(data: data, encoding: .utf8) {
                if output.contains("attribute") || output.contains("profileIdentifier") {
                    results.append(DetectionResult(
                        category: "Device Management",
                        name: "MDM Profile Detected",
                        details: "This device appears to be enrolled in Mobile Device Management.\n" +
                                 "This is common for work computers.\n\n" +
                                 "To view profiles: System Preferences → Profiles\n\n" +
                                 "MDM can:\n" +
                                 "• Install/remove apps\n" +
                                 "• Configure settings\n" +
                                 "• Monitor device location\n" +
                                 "• Remotely wipe device",
                        severity: .medium,
                        path: nil
                    ))
                }
            }
        } catch {
            // profiles command may not work
        }

        // Check enrollment status via system_profiler
        let task2 = Process()
        task2.launchPath = "/usr/sbin/system_profiler"
        task2.arguments = ["SPConfigurationProfileDataType"]

        let pipe2 = Pipe()
        task2.standardOutput = pipe2
        task2.standardError = FileHandle.nullDevice

        do {
            try task2.run()
            task2.waitUntilExit()

            let data = pipe2.fileHandleForReading.readDataToEndOfFile()
            if let output = String(data: data, encoding: .utf8) {
                if output.contains("Configuration Profile") {
                    results.append(DetectionResult(
                        category: "Configuration Profiles",
                        name: "System Profiles Found",
                        details: "Configuration profiles are installed on this system.\n" +
                                 "Run: system_profiler SPConfigurationProfileDataType\n" +
                                 "to see full details.",
                        severity: .info,
                        path: nil
                    ))
                }
            }
        } catch {
            // May not have permission
        }

        return results
    }
}

// MARK: - Main Scanner

class MonitoringDetector {
    let processScanner = ProcessScanner()
    let fileSystemScanner = FileSystemScanner()
    let permissionScanner = PermissionScanner()
    let networkScanner = NetworkScanner()
    let browserScanner = BrowserExtensionScanner()
    let mdmScanner = MDMScanner()

    func runFullScan() -> [DetectionResult] {
        var allResults: [DetectionResult] = []

        print("\n🔍 Starting Monitoring Software Detection Scan...\n")
        print("=" .padding(toLength: 60, withPad: "=", startingAt: 0))

        // Scan running processes
        print("\n📊 Scanning running processes...")
        allResults.append(contentsOf: processScanner.scanForKnownSoftware())
        allResults.append(contentsOf: processScanner.scanForSuspiciousProcesses())

        // Scan file system
        print("📁 Scanning file system for known software...")
        allResults.append(contentsOf: fileSystemScanner.scanKnownPaths())

        // Scan launch agents
        print("🚀 Scanning launch agents and daemons...")
        allResults.append(contentsOf: fileSystemScanner.scanLaunchAgents())

        // Scan hidden files
        print("👁  Scanning for hidden files...")
        allResults.append(contentsOf: fileSystemScanner.scanHiddenFiles())

        // Check permissions
        print("🔐 Checking system permissions...")
        allResults.append(contentsOf: permissionScanner.checkTCCDatabase())
        allResults.append(contentsOf: permissionScanner.checkSystemExtensions())

        // Scan network
        print("🌐 Scanning network connections...")
        allResults.append(contentsOf: networkScanner.scanListeningPorts())

        // Check browser extensions
        print("🌍 Checking browser extensions...")
        allResults.append(contentsOf: browserScanner.scanExtensions())

        // Check MDM enrollment
        print("📱 Checking MDM enrollment...")
        allResults.append(contentsOf: mdmScanner.checkMDMEnrollment())

        return allResults
    }

    func printResults(_ results: [DetectionResult]) {
        print("\n" + "=".padding(toLength: 60, withPad: "=", startingAt: 0))
        print("📋 SCAN RESULTS")
        print("=".padding(toLength: 60, withPad: "=", startingAt: 0))

        // Group by severity
        let highSeverity = results.filter { $0.severity == .high }
        let mediumSeverity = results.filter { $0.severity == .medium }
        let lowSeverity = results.filter { $0.severity == .low }
        let infoItems = results.filter { $0.severity == .info }

        // Print summary
        print("\n📊 SUMMARY")
        print("-".padding(toLength: 40, withPad: "-", startingAt: 0))
        print("🔴 High Severity:   \(highSeverity.count)")
        print("🟡 Medium Severity: \(mediumSeverity.count)")
        print("🟢 Low Severity:    \(lowSeverity.count)")
        print("ℹ️  Informational:   \(infoItems.count)")

        if !highSeverity.isEmpty {
            print("\n" + "⚠️  HIGH SEVERITY FINDINGS ".padding(toLength: 60, withPad: "⚠️ ", startingAt: 0))
            for result in highSeverity {
                printResult(result)
            }
        }

        if !mediumSeverity.isEmpty {
            print("\n" + "🟡 MEDIUM SEVERITY FINDINGS ".padding(toLength: 60, withPad: "-", startingAt: 0))
            for result in mediumSeverity {
                printResult(result)
            }
        }

        if !lowSeverity.isEmpty {
            print("\n" + "🟢 LOW SEVERITY FINDINGS ".padding(toLength: 60, withPad: "-", startingAt: 0))
            for result in lowSeverity {
                printResult(result)
            }
        }

        if !infoItems.isEmpty {
            print("\n" + "ℹ️  INFORMATIONAL ".padding(toLength: 60, withPad: "-", startingAt: 0))
            for result in infoItems {
                printResult(result)
            }
        }

        if highSeverity.isEmpty && mediumSeverity.isEmpty && lowSeverity.isEmpty {
            print("\n✅ No concerning monitoring software detected!")
            print("   However, this scan may not detect all monitoring software.")
            print("   For thorough security, also manually check:")
            print("   • System Preferences → Security & Privacy → Privacy")
            print("   • Activity Monitor for unfamiliar processes")
            print("   • Network connections with 'lsof -i'")
        }

        print("\n" + "=".padding(toLength: 60, withPad: "=", startingAt: 0))
        print("Scan completed at: \(Date())")
        print("=".padding(toLength: 60, withPad: "=", startingAt: 0) + "\n")
    }

    private func printResult(_ result: DetectionResult) {
        print("\n[\(result.severity.rawValue)] \(result.category)")
        print("   Name: \(result.name)")
        print("   Details: \(result.details.replacingOccurrences(of: "\n", with: "\n            "))")
        if let path = result.path {
            print("   Path: \(path)")
        }
    }
}

// MARK: - Main Execution

print("""

╔══════════════════════════════════════════════════════════════╗
║          macOS Monitoring Software Detector v1.0             ║
║                                                              ║
║  A defensive security tool to help you identify monitoring   ║
║  software that may be installed on your Mac.                 ║
║                                                              ║
║  This tool checks for:                                       ║
║  • Known employee monitoring software                        ║
║  • Parental control applications                             ║
║  • Commercial spyware                                        ║
║  • Suspicious processes and launch agents                    ║
║  • MDM (Mobile Device Management) enrollment                 ║
║  • Remote access tools                                       ║
║  • Browser extensions                                        ║
╚══════════════════════════════════════════════════════════════╝

""")

let detector = MonitoringDetector()
let results = detector.runFullScan()
detector.printResults(results)

print("""

📌 RECOMMENDATIONS
------------------
1. If you found HIGH severity items you didn't install:
   - Consider them potentially unauthorized spyware
   - Document findings before removal
   - Remove the software or seek professional help

2. If you found MEDIUM severity items:
   - Verify if you or your employer installed them
   - Check with IT if this is a work computer
   - Decide if you're comfortable with them

3. For a more thorough check:
   - Use Activity Monitor to review all processes
   - Check System Preferences → Security & Privacy → Privacy
   - Review all apps with Accessibility permissions
   - Check Screen Recording and Input Monitoring permissions
   - Consider using Objective-See's free tools (KnockKnock, BlockBlock)

4. If this is a work computer:
   - Monitoring software may be legitimate and expected
   - Check your employment agreement
   - Contact IT/HR with questions

""")
