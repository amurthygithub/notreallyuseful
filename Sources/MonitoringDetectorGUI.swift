#!/usr/bin/env swift
//
//  MonitoringDetectorGUI.swift
//  SwiftUI-based GUI for the Monitoring Detector
//
//  Run with: swift MonitoringDetectorGUI.swift
//  Or compile with: swiftc -o MonitoringDetectorGUI MonitoringDetectorGUI.swift
//

import SwiftUI
import Foundation

// MARK: - Data Models

enum Severity: String, CaseIterable {
    case high = "High"
    case medium = "Medium"
    case low = "Low"
    case info = "Info"

    var color: Color {
        switch self {
        case .high: return .red
        case .medium: return .orange
        case .low: return .green
        case .info: return .blue
        }
    }

    var icon: String {
        switch self {
        case .high: return "exclamationmark.triangle.fill"
        case .medium: return "exclamationmark.circle.fill"
        case .low: return "checkmark.circle.fill"
        case .info: return "info.circle.fill"
        }
    }
}

struct Finding: Identifiable {
    let id = UUID()
    let category: String
    let name: String
    let details: String
    let severity: Severity
    let path: String?
}

struct KnownSoftware {
    let name: String
    let bundleIds: [String]
    let processes: [String]
    let paths: [String]
    let description: String
    let isLegit: Bool
}

// MARK: - Known Software Database

let softwareDatabase: [KnownSoftware] = [
    // Employee Monitoring
    KnownSoftware(name: "Hubstaff", bundleIds: ["com.hubstaff.desktop"], processes: ["Hubstaff"], paths: ["/Applications/Hubstaff.app"], description: "Employee time tracking", isLegit: true),
    KnownSoftware(name: "Time Doctor", bundleIds: ["com.timedoctor.desktop"], processes: ["Time Doctor"], paths: ["/Applications/Time Doctor.app"], description: "Employee monitoring with screenshots", isLegit: true),
    KnownSoftware(name: "ActivTrak", bundleIds: ["com.activtrak.agent"], processes: ["ActivTrak", "svchostd"], paths: ["/Library/Application Support/ActivTrak"], description: "Employee productivity tracking", isLegit: true),
    KnownSoftware(name: "Teramind", bundleIds: ["com.teramind.agent"], processes: ["teramind"], paths: ["/Library/Application Support/Teramind"], description: "Enterprise monitoring", isLegit: true),
    KnownSoftware(name: "DeskTime", bundleIds: ["com.desktime.desktop"], processes: ["DeskTime"], paths: ["/Applications/DeskTime.app"], description: "Time tracking", isLegit: true),

    // Parental Control
    KnownSoftware(name: "Qustodio", bundleIds: ["com.qustodio.qustodioapp"], processes: ["Qustodio"], paths: ["/Applications/Qustodio.app"], description: "Parental control", isLegit: true),
    KnownSoftware(name: "Net Nanny", bundleIds: ["com.netnanny.client"], processes: ["Net Nanny"], paths: ["/Applications/Net Nanny.app"], description: "Web filtering", isLegit: true),
    KnownSoftware(name: "Bark", bundleIds: ["com.bark.desktop"], processes: ["Bark"], paths: ["/Applications/Bark.app"], description: "Parental monitoring", isLegit: true),

    // Spyware
    KnownSoftware(name: "mSpy", bundleIds: ["com.mspy.agent"], processes: ["mspy", "msservice"], paths: ["/Library/Application Support/.mspy"], description: "Commercial spyware", isLegit: false),
    KnownSoftware(name: "FlexiSpy", bundleIds: ["com.yourapp.service"], processes: ["flexispy", "fsservice"], paths: ["/Library/.flexispy"], description: "Commercial spyware", isLegit: false),
    KnownSoftware(name: "Cocospy", bundleIds: ["com.cocospy.service"], processes: ["cocospy"], paths: ["/Library/.cocospy"], description: "Commercial spyware", isLegit: false),
    KnownSoftware(name: "XNSPY", bundleIds: ["com.xnspy.service"], processes: ["xnspy"], paths: ["/Library/.xnspy"], description: "Commercial spyware", isLegit: false),
    KnownSoftware(name: "Hoverwatch", bundleIds: ["com.hoverwatch.agent"], processes: ["hoverwatch"], paths: ["/Library/Application Support/.hw"], description: "Commercial spyware", isLegit: false),

    // MDM
    KnownSoftware(name: "Jamf Pro", bundleIds: ["com.jamfsoftware.jamf"], processes: ["jamf", "JamfAgent"], paths: ["/usr/local/jamf"], description: "Enterprise MDM", isLegit: true),
    KnownSoftware(name: "Kandji", bundleIds: ["io.kandji.KandjiAgent"], processes: ["kandji-agent"], paths: ["/Library/Kandji"], description: "Enterprise MDM", isLegit: true),
    KnownSoftware(name: "Mosyle", bundleIds: ["com.mosyle.agent"], processes: ["Mosyle"], paths: ["/Library/Application Support/Mosyle"], description: "Enterprise MDM", isLegit: true),

    // Remote Access
    KnownSoftware(name: "TeamViewer", bundleIds: ["com.teamviewer.teamviewer"], processes: ["TeamViewer"], paths: ["/Applications/TeamViewer.app"], description: "Remote access", isLegit: true),
    KnownSoftware(name: "AnyDesk", bundleIds: ["com.philandro.anydesk"], processes: ["AnyDesk"], paths: ["/Applications/AnyDesk.app"], description: "Remote access", isLegit: true),
]

// MARK: - Scanner

class Scanner: ObservableObject {
    @Published var findings: [Finding] = []
    @Published var isScanning = false
    @Published var scanProgress: String = ""

    func scan() {
        isScanning = true
        findings = []

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.updateProgress("Scanning processes...")
            self?.scanProcesses()

            self?.updateProgress("Scanning file system...")
            self?.scanFileSystem()

            self?.updateProgress("Scanning launch agents...")
            self?.scanLaunchAgents()

            self?.updateProgress("Checking MDM enrollment...")
            self?.checkMDM()

            self?.updateProgress("Adding recommendations...")
            self?.addInfoItems()

            DispatchQueue.main.async {
                self?.isScanning = false
                self?.scanProgress = "Scan complete!"
            }
        }
    }

    private func updateProgress(_ message: String) {
        DispatchQueue.main.async {
            self.scanProgress = message
        }
    }

    private func addFinding(_ finding: Finding) {
        DispatchQueue.main.async {
            self.findings.append(finding)
        }
    }

    private func scanProcesses() {
        let task = Process()
        task.launchPath = "/bin/ps"
        task.arguments = ["-eo", "comm"]

        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = FileHandle.nullDevice

        do {
            try task.run()
            task.waitUntilExit()

            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            if let output = String(data: data, encoding: .utf8) {
                let processes = Set(output.lowercased().components(separatedBy: "\n"))

                for software in softwareDatabase {
                    for proc in software.processes {
                        if processes.contains(where: { $0.contains(proc.lowercased()) }) {
                            addFinding(Finding(
                                category: "Running Process",
                                name: software.name,
                                details: software.description,
                                severity: software.isLegit ? .medium : .high,
                                path: nil
                            ))
                            break
                        }
                    }
                }
            }
        } catch {}
    }

    private func scanFileSystem() {
        let fm = FileManager.default

        for software in softwareDatabase {
            for path in software.paths {
                let expanded = NSString(string: path).expandingTildeInPath
                if fm.fileExists(atPath: expanded) {
                    addFinding(Finding(
                        category: "Installed Software",
                        name: software.name,
                        details: software.description,
                        severity: software.isLegit ? .medium : .high,
                        path: expanded
                    ))
                    break
                }
            }
        }
    }

    private func scanLaunchAgents() {
        let fm = FileManager.default
        let paths = [
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
            NSHomeDirectory() + "/Library/LaunchAgents"
        ]

        for launchPath in paths {
            guard let files = try? fm.contentsOfDirectory(atPath: launchPath) else { continue }

            for file in files {
                for software in softwareDatabase {
                    for bundleId in software.bundleIds {
                        if file.lowercased().contains(bundleId.lowercased()) {
                            addFinding(Finding(
                                category: "Launch Agent",
                                name: software.name,
                                details: "Found: \(file)",
                                severity: software.isLegit ? .medium : .high,
                                path: launchPath + "/" + file
                            ))
                        }
                    }
                }
            }
        }
    }

    private func checkMDM() {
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
                    addFinding(Finding(
                        category: "Device Management",
                        name: "MDM Enrolled",
                        details: "This device is managed by MDM.\nGo to System Preferences → Profiles to see details.",
                        severity: .medium,
                        path: nil
                    ))
                }
            }
        } catch {}
    }

    private func addInfoItems() {
        addFinding(Finding(
            category: "Manual Check Recommended",
            name: "Privacy Permissions",
            details: "Check System Preferences → Security & Privacy → Privacy\nReview: Accessibility, Screen Recording, Input Monitoring",
            severity: .info,
            path: nil
        ))

        addFinding(Finding(
            category: "Manual Check Recommended",
            name: "Browser Extensions",
            details: "Review extensions in Safari, Chrome, and Firefox for suspicious add-ons",
            severity: .info,
            path: nil
        ))
    }
}

// MARK: - Views

struct FindingRow: View {
    let finding: Finding

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: finding.severity.icon)
                .foregroundColor(finding.severity.color)
                .font(.title2)

            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text(finding.name)
                        .font(.headline)
                    Text("(\(finding.category))")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }

                Text(finding.details)
                    .font(.subheadline)
                    .foregroundColor(.secondary)

                if let path = finding.path {
                    Text(path)
                        .font(.caption)
                        .foregroundColor(.blue)
                }
            }

            Spacer()

            Text(finding.severity.rawValue)
                .font(.caption)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(finding.severity.color.opacity(0.2))
                .cornerRadius(4)
        }
        .padding(.vertical, 8)
    }
}

struct SummaryView: View {
    let findings: [Finding]

    var highCount: Int { findings.filter { $0.severity == .high }.count }
    var mediumCount: Int { findings.filter { $0.severity == .medium }.count }
    var lowCount: Int { findings.filter { $0.severity == .low }.count }
    var infoCount: Int { findings.filter { $0.severity == .info }.count }

    var body: some View {
        HStack(spacing: 20) {
            SummaryItem(count: highCount, label: "High", color: .red)
            SummaryItem(count: mediumCount, label: "Medium", color: .orange)
            SummaryItem(count: lowCount, label: "Low", color: .green)
            SummaryItem(count: infoCount, label: "Info", color: .blue)
        }
        .padding()
        .background(Color(NSColor.controlBackgroundColor))
        .cornerRadius(10)
    }
}

struct SummaryItem: View {
    let count: Int
    let label: String
    let color: Color

    var body: some View {
        VStack {
            Text("\(count)")
                .font(.title)
                .fontWeight(.bold)
                .foregroundColor(color)
            Text(label)
                .font(.caption)
                .foregroundColor(.secondary)
        }
        .frame(minWidth: 60)
    }
}

struct ContentView: View {
    @StateObject private var scanner = Scanner()

    var body: some View {
        VStack(spacing: 0) {
            // Header
            VStack(spacing: 8) {
                Image(systemName: "shield.checkerboard")
                    .font(.system(size: 48))
                    .foregroundColor(.blue)

                Text("Monitoring Detector")
                    .font(.largeTitle)
                    .fontWeight(.bold)

                Text("Detect monitoring software on your Mac")
                    .font(.subheadline)
                    .foregroundColor(.secondary)
            }
            .padding(.top, 20)

            // Scan Button
            Button(action: { scanner.scan() }) {
                HStack {
                    if scanner.isScanning {
                        ProgressView()
                            .scaleEffect(0.8)
                            .padding(.trailing, 4)
                    } else {
                        Image(systemName: "magnifyingglass")
                    }
                    Text(scanner.isScanning ? scanner.scanProgress : "Start Scan")
                }
                .frame(minWidth: 200)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(scanner.isScanning)
            .padding(.vertical, 20)

            // Summary
            if !scanner.findings.isEmpty {
                SummaryView(findings: scanner.findings)
                    .padding(.horizontal)
            }

            // Results
            if scanner.findings.isEmpty && !scanner.isScanning {
                Spacer()
                VStack(spacing: 12) {
                    Image(systemName: "checkmark.shield")
                        .font(.system(size: 64))
                        .foregroundColor(.green)
                    Text("Click 'Start Scan' to check for monitoring software")
                        .foregroundColor(.secondary)
                }
                Spacer()
            } else {
                List(scanner.findings) { finding in
                    FindingRow(finding: finding)
                }
                .listStyle(.inset)
            }

            // Footer
            HStack {
                Text("💡 Tip: Also check System Preferences → Security & Privacy → Privacy")
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            .padding()
        }
        .frame(minWidth: 600, minHeight: 500)
    }
}

// MARK: - App Entry Point

@available(macOS 11.0, *)
struct MonitoringDetectorApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
        .windowStyle(.hiddenTitleBar)
    }
}

// For running as a script
if #available(macOS 11.0, *) {
    MonitoringDetectorApp.main()
} else {
    print("This GUI requires macOS 11.0 or later.")
    print("Please use the command-line version: MonitoringDetector.swift")
}
