//
//  MonitoringDatabase.swift
//  Comprehensive database of monitoring software with full capability profiles
//

import Foundation

// MARK: - Data Collection Types

enum DataCollectionType: String, CaseIterable, Codable {
    // Input Monitoring
    case keystrokes = "Keystrokes"
    case mouseActivity = "Mouse Activity"
    case clipboardContent = "Clipboard Content"

    // Visual Monitoring
    case screenshots = "Screenshots"
    case screenRecording = "Screen Recording"
    case webcamCapture = "Webcam Capture"

    // Audio Monitoring
    case microphoneRecording = "Microphone Recording"
    case audioCapture = "System Audio"

    // Application Monitoring
    case applicationUsage = "Application Usage"
    case activeWindowTitles = "Window Titles"
    case applicationLaunches = "App Launches"
    case documentAccess = "Document Access"

    // Web & Communication
    case browserHistory = "Browser History"
    case browserSearches = "Search Queries"
    case emailContent = "Email Content"
    case emailMetadata = "Email Metadata"
    case chatMessages = "Chat/IM Messages"
    case socialMedia = "Social Media Activity"
    case webFormData = "Web Form Data"

    // File Monitoring
    case fileTransfers = "File Transfers"
    case fileModifications = "File Changes"
    case cloudStorage = "Cloud Storage Access"
    case usbActivity = "USB Device Activity"
    case printActivity = "Print Jobs"

    // Network Monitoring
    case networkTraffic = "Network Traffic"
    case networkConnections = "Network Connections"
    case bandwidthUsage = "Bandwidth Usage"
    case vpnDetection = "VPN Detection"

    // Location & Identity
    case gpsLocation = "GPS Location"
    case wifiLocation = "WiFi-based Location"
    case ipAddress = "IP Address Tracking"

    // System & Security
    case installedSoftware = "Installed Software"
    case systemInfo = "System Information"
    case securityEvents = "Security Events"
    case loginActivity = "Login/Logout Times"

    // Productivity Metrics
    case idleTime = "Idle Time"
    case productivityScores = "Productivity Scoring"
    case projectTracking = "Project Time"
    case attendanceTracking = "Attendance"

    // Advanced/Invasive
    case passwordCapture = "Password Capture"
    case bankingData = "Banking/Financial Data"
    case sslInspection = "SSL/TLS Inspection"
    case remoteControl = "Remote Control"
    case silentInstall = "Silent Installation"
}

// MARK: - Monitoring Software Category

enum MonitoringCategory: String, Codable {
    case employeeMonitoring = "Employee Monitoring"
    case timeTracking = "Time Tracking"
    case parentalControl = "Parental Control"
    case commercialSpyware = "Commercial Spyware"
    case stalkerware = "Stalkerware"
    case enterpriseMDM = "Enterprise MDM"
    case enterpriseDLP = "Data Loss Prevention"
    case enterpriseUEM = "Unified Endpoint Management"
    case remoteAccess = "Remote Access"
    case networkMonitoring = "Network Monitoring"
    case securitySoftware = "Security Software"
    case systemManagement = "System Management"
}

// MARK: - Transmission Method

enum TransmissionMethod: String, Codable {
    case cloudRealtime = "Real-time Cloud Upload"
    case cloudPeriodic = "Periodic Cloud Sync"
    case localServer = "Local Server"
    case emailReports = "Email Reports"
    case localOnly = "Local Storage Only"
    case p2p = "Peer-to-Peer"
    case covert = "Covert/Hidden Channels"
}

// MARK: - Visibility Level

enum VisibilityLevel: String, Codable {
    case visible = "Visible to User"
    case hidden = "Hidden/Stealth Mode"
    case configurable = "Configurable"
    case systemTray = "System Tray Only"
    case invisible = "Completely Invisible"
}

// MARK: - Monitoring Software Profile

struct MonitoringSoftwareProfile: Codable {
    let name: String
    let vendor: String
    let category: MonitoringCategory
    let description: String

    // Detection Signatures
    let bundleIdentifiers: [String]
    let processNames: [String]
    let filePaths: [String]
    let launchAgentPatterns: [String]
    let networkEndpoints: [String]
    let registryKeys: [String]  // For cross-platform reference

    // Capabilities
    let dataCollectionTypes: [DataCollectionType]
    let transmissionMethod: TransmissionMethod
    let visibilityLevel: VisibilityLevel

    // Risk Assessment
    let requiresAdminInstall: Bool
    let canBeRemovedByUser: Bool
    let hasStealthMode: Bool
    let interceptsSSL: Bool
    let requiresKernelExtension: Bool

    // Additional Info
    let typicalUseCase: String
    let legalInWorkplace: Bool
    let knownDataBreaches: Bool
    let websiteURL: String?
}

// MARK: - Comprehensive Database

let monitoringSoftwareDatabase: [MonitoringSoftwareProfile] = [

    // ============================================================================
    // EMPLOYEE MONITORING - ENTERPRISE TIER
    // ============================================================================

    MonitoringSoftwareProfile(
        name: "Teramind",
        vendor: "Teramind Inc.",
        category: .employeeMonitoring,
        description: "Enterprise-grade employee monitoring with behavior analytics, DLP, and insider threat detection",
        bundleIdentifiers: ["com.teramind.agent", "com.teramind.endpoint"],
        processNames: ["teramind", "tmAgent", "tmService", "TeramindAgent"],
        filePaths: [
            "/Library/Application Support/Teramind",
            "/usr/local/teramind",
            "/opt/teramind"
        ],
        launchAgentPatterns: ["com.teramind"],
        networkEndpoints: ["*.teramind.co", "agent.teramind.co"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .screenshots, .screenRecording, .applicationUsage,
            .activeWindowTitles, .browserHistory, .emailContent, .emailMetadata,
            .chatMessages, .fileTransfers, .fileModifications, .networkTraffic,
            .clipboardContent, .printActivity, .usbActivity, .loginActivity,
            .idleTime, .productivityScores, .webcamCapture
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .configurable,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: true,
        requiresKernelExtension: false,
        typicalUseCase: "Enterprise insider threat detection and compliance",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.teramind.co"
    ),

    MonitoringSoftwareProfile(
        name: "ActivTrak",
        vendor: "ActivTrak Inc.",
        category: .employeeMonitoring,
        description: "Workforce analytics and productivity monitoring platform",
        bundleIdentifiers: ["com.activtrak.agent", "com.activtrak.service"],
        processNames: ["ActivTrak", "activtrak", "svchostd", "atservice"],
        filePaths: [
            "/Library/Application Support/ActivTrak",
            "/usr/local/activtrak",
            "/Library/ActivTrak"
        ],
        launchAgentPatterns: ["com.activtrak"],
        networkEndpoints: ["*.activtrak.com", "agent.activtrak.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenshots, .applicationUsage, .activeWindowTitles, .browserHistory,
            .browserSearches, .idleTime, .productivityScores, .loginActivity,
            .networkConnections
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .configurable,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Workforce productivity analytics",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.activtrak.com"
    ),

    MonitoringSoftwareProfile(
        name: "Veriato Cerebral",
        vendor: "Veriato (formerly SpectorSoft)",
        category: .employeeMonitoring,
        description: "AI-powered insider threat detection and user behavior analytics",
        bundleIdentifiers: ["com.veriato.cerebral", "com.veriato.agent", "com.spectorsoft.agent"],
        processNames: ["veriato", "cerebral", "spector", "vragent", "SpectorAgent"],
        filePaths: [
            "/Library/Application Support/Veriato",
            "/Library/Application Support/Spector",
            "/usr/local/veriato"
        ],
        launchAgentPatterns: ["com.veriato", "com.spector"],
        networkEndpoints: ["*.veriato.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .screenshots, .screenRecording, .applicationUsage,
            .activeWindowTitles, .browserHistory, .emailContent, .chatMessages,
            .fileTransfers, .fileModifications, .networkTraffic, .clipboardContent,
            .printActivity, .socialMedia, .loginActivity, .webcamCapture,
            .passwordCapture
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .hidden,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: true,
        requiresKernelExtension: false,
        typicalUseCase: "Insider threat detection and forensics",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.veriato.com"
    ),

    MonitoringSoftwareProfile(
        name: "InterGuard",
        vendor: "Awareness Technologies",
        category: .employeeMonitoring,
        description: "Employee monitoring with data loss prevention capabilities",
        bundleIdentifiers: ["com.interguard.agent", "com.awarenesstech.ig"],
        processNames: ["interguard", "igagent", "IGService", "awarenesstech"],
        filePaths: [
            "/Library/Application Support/InterGuard",
            "/usr/local/interguard",
            "/Library/InterGuard"
        ],
        launchAgentPatterns: ["com.interguard", "com.awareness"],
        networkEndpoints: ["*.intergaurd.com", "*.awarenesstech.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .screenshots, .applicationUsage, .activeWindowTitles,
            .browserHistory, .emailContent, .chatMessages, .fileTransfers,
            .clipboardContent, .printActivity, .socialMedia, .loginActivity
        ],
        transmissionMethod: .cloudPeriodic,
        visibilityLevel: .configurable,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "SMB employee monitoring",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.intergaurd.com"
    ),

    MonitoringSoftwareProfile(
        name: "Controlio",
        vendor: "Controlio",
        category: .employeeMonitoring,
        description: "Real-time employee monitoring and productivity tracking",
        bundleIdentifiers: ["com.controlio.agent"],
        processNames: ["controlio", "ControlioAgent", "ctlagent"],
        filePaths: [
            "/Library/Application Support/Controlio",
            "/usr/local/controlio"
        ],
        launchAgentPatterns: ["com.controlio"],
        networkEndpoints: ["*.controlio.net"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenshots, .screenRecording, .applicationUsage, .activeWindowTitles,
            .browserHistory, .keystrokes, .idleTime, .loginActivity
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .hidden,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Remote employee monitoring",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.controlio.net"
    ),

    MonitoringSoftwareProfile(
        name: "Workpuls (Insightful)",
        vendor: "Insightful (formerly Workpuls)",
        category: .employeeMonitoring,
        description: "Workforce analytics and automatic time tracking",
        bundleIdentifiers: ["com.workpuls.agent", "com.insightful.agent"],
        processNames: ["workpuls", "insightful", "wpagent"],
        filePaths: [
            "/Library/Application Support/Workpuls",
            "/Library/Application Support/Insightful"
        ],
        launchAgentPatterns: ["com.workpuls", "com.insightful"],
        networkEndpoints: ["*.workpuls.com", "*.insightful.io"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenshots, .applicationUsage, .activeWindowTitles, .browserHistory,
            .idleTime, .productivityScores, .loginActivity, .projectTracking
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .configurable,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Remote team productivity",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.insightful.io"
    ),

    MonitoringSoftwareProfile(
        name: "Kickidler",
        vendor: "Kickidler",
        category: .employeeMonitoring,
        description: "Employee monitoring with video recording of screens",
        bundleIdentifiers: ["com.kickidler.grabber"],
        processNames: ["kickidler", "Grabber", "KickidlerGrabber"],
        filePaths: [
            "/Library/Application Support/Kickidler",
            "/Applications/Kickidler Grabber.app"
        ],
        launchAgentPatterns: ["com.kickidler"],
        networkEndpoints: ["*.kickidler.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenRecording, .keystrokes, .applicationUsage, .activeWindowTitles,
            .browserHistory, .idleTime, .loginActivity, .remoteControl
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .configurable,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Detailed employee activity recording",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.kickidler.com"
    ),

    MonitoringSoftwareProfile(
        name: "CurrentWare",
        vendor: "CurrentWare",
        category: .employeeMonitoring,
        description: "Suite of employee monitoring and web filtering tools",
        bundleIdentifiers: ["com.currentware.agent"],
        processNames: ["currentware", "cwagent", "BrowseControl", "BrowseReporter"],
        filePaths: [
            "/Library/Application Support/CurrentWare",
            "/usr/local/currentware"
        ],
        launchAgentPatterns: ["com.currentware"],
        networkEndpoints: ["*.currentware.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .browserHistory, .browserSearches, .applicationUsage, .screenshots,
            .bandwidthUsage, .printActivity, .usbActivity, .loginActivity
        ],
        transmissionMethod: .localServer,
        visibilityLevel: .configurable,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "On-premise employee monitoring",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.currentware.com"
    ),

    MonitoringSoftwareProfile(
        name: "StaffCop",
        vendor: "Atom Security",
        category: .employeeMonitoring,
        description: "Enterprise employee monitoring and insider threat prevention",
        bundleIdentifiers: ["com.staffcop.agent", "com.atomsecurity.staffcop"],
        processNames: ["staffcop", "scagent", "StaffCopAgent"],
        filePaths: [
            "/Library/Application Support/StaffCop",
            "/usr/local/staffcop"
        ],
        launchAgentPatterns: ["com.staffcop", "com.atom"],
        networkEndpoints: ["*.staffcop.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .screenshots, .screenRecording, .applicationUsage,
            .browserHistory, .emailContent, .chatMessages, .fileTransfers,
            .fileModifications, .clipboardContent, .printActivity, .usbActivity,
            .webcamCapture, .microphoneRecording, .networkTraffic
        ],
        transmissionMethod: .localServer,
        visibilityLevel: .hidden,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: true,
        requiresKernelExtension: false,
        typicalUseCase: "On-premise enterprise monitoring",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.staffcop.com"
    ),

    // ============================================================================
    // TIME TRACKING SOFTWARE
    // ============================================================================

    MonitoringSoftwareProfile(
        name: "Hubstaff",
        vendor: "Hubstaff",
        category: .timeTracking,
        description: "Time tracking with screenshots and activity monitoring",
        bundleIdentifiers: ["com.hubstaff.desktop", "com.hubstaff.app"],
        processNames: ["Hubstaff", "hubstaff", "HubstaffHelper"],
        filePaths: [
            "/Applications/Hubstaff.app",
            "/Library/Application Support/Hubstaff"
        ],
        launchAgentPatterns: ["com.hubstaff"],
        networkEndpoints: ["*.hubstaff.com", "api.hubstaff.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenshots, .applicationUsage, .activeWindowTitles, .idleTime,
            .gpsLocation, .projectTracking, .mouseActivity, .keystrokes
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: false,
        canBeRemovedByUser: true,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Freelancer and remote team time tracking",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://hubstaff.com"
    ),

    MonitoringSoftwareProfile(
        name: "Time Doctor",
        vendor: "Time Doctor LLC",
        category: .timeTracking,
        description: "Time tracking with screenshots, webcam shots, and productivity monitoring",
        bundleIdentifiers: ["com.timedoctor.desktop", "com.timedoctor.app", "com.timedoctor2"],
        processNames: ["Time Doctor", "timedoctor", "TimeDoctor2", "tdagent"],
        filePaths: [
            "/Applications/Time Doctor.app",
            "/Applications/Time Doctor 2.app",
            "/Library/Application Support/TimeDoctor"
        ],
        launchAgentPatterns: ["com.timedoctor"],
        networkEndpoints: ["*.timedoctor.com", "api.timedoctor.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenshots, .webcamCapture, .applicationUsage, .activeWindowTitles,
            .browserHistory, .idleTime, .mouseActivity, .keystrokes,
            .projectTracking, .productivityScores
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: false,
        canBeRemovedByUser: true,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Remote employee time tracking with verification",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.timedoctor.com"
    ),

    MonitoringSoftwareProfile(
        name: "DeskTime",
        vendor: "Draugiem Group",
        category: .timeTracking,
        description: "Automatic time tracking and productivity analysis",
        bundleIdentifiers: ["com.desktime.desktop", "com.desktime.app"],
        processNames: ["DeskTime", "desktime", "DeskTimeHelper"],
        filePaths: [
            "/Applications/DeskTime.app",
            "/Library/Application Support/DeskTime"
        ],
        launchAgentPatterns: ["com.desktime"],
        networkEndpoints: ["*.desktime.com", "api.desktime.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenshots, .applicationUsage, .activeWindowTitles, .browserHistory,
            .idleTime, .productivityScores, .projectTracking
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: false,
        canBeRemovedByUser: true,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Team productivity tracking",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://desktime.com"
    ),

    MonitoringSoftwareProfile(
        name: "Toggl Track",
        vendor: "Toggl",
        category: .timeTracking,
        description: "Simple time tracking for teams",
        bundleIdentifiers: ["com.toggl.toggldesktop", "com.toggl.track"],
        processNames: ["Toggl Track", "TogglDesktop", "toggl"],
        filePaths: [
            "/Applications/Toggl Track.app",
            "/Applications/TogglDesktop.app"
        ],
        launchAgentPatterns: ["com.toggl"],
        networkEndpoints: ["*.toggl.com", "api.track.toggl.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .projectTracking, .idleTime
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: false,
        canBeRemovedByUser: true,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Voluntary time tracking",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://toggl.com/track"
    ),

    MonitoringSoftwareProfile(
        name: "Clockify",
        vendor: "CAKE.com Inc.",
        category: .timeTracking,
        description: "Free time tracker with optional screenshots",
        bundleIdentifiers: ["com.clockify.desktop"],
        processNames: ["Clockify", "clockify"],
        filePaths: [
            "/Applications/Clockify.app"
        ],
        launchAgentPatterns: ["com.clockify"],
        networkEndpoints: ["*.clockify.me", "api.clockify.me"],
        registryKeys: [],
        dataCollectionTypes: [
            .projectTracking, .idleTime, .screenshots
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: false,
        canBeRemovedByUser: true,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Basic time tracking",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://clockify.me"
    ),

    MonitoringSoftwareProfile(
        name: "RescueTime",
        vendor: "RescueTime",
        category: .timeTracking,
        description: "Automatic time tracking and focus management",
        bundleIdentifiers: ["com.rescuetime.RescueTime"],
        processNames: ["RescueTime", "rescuetime"],
        filePaths: [
            "/Applications/RescueTime.app",
            "/Library/Application Support/RescueTime"
        ],
        launchAgentPatterns: ["com.rescuetime"],
        networkEndpoints: ["*.rescuetime.com", "api.rescuetime.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .applicationUsage, .activeWindowTitles, .browserHistory, .idleTime,
            .productivityScores
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: false,
        canBeRemovedByUser: true,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Personal productivity tracking",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.rescuetime.com"
    ),

    // ============================================================================
    // COMMERCIAL SPYWARE / STALKERWARE
    // ============================================================================

    MonitoringSoftwareProfile(
        name: "mSpy",
        vendor: "mSpy (Brainstack Limited)",
        category: .stalkerware,
        description: "Commercial spyware marketed as parental control, frequently used for stalking",
        bundleIdentifiers: ["com.mspy.agent", "com.mspy.service"],
        processNames: ["mspy", "mspyagent", "msservice", "mspylite", "iphoneservice"],
        filePaths: [
            "/Library/Application Support/.mspy",
            "/var/tmp/.ms",
            "/private/var/.mspy",
            "/Library/.msdata"
        ],
        launchAgentPatterns: ["com.mspy", "com.ms.", ".mspy"],
        networkEndpoints: ["*.mspy.com", "*.mspyonline.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .screenshots, .gpsLocation, .browserHistory,
            .chatMessages, .socialMedia, .emailContent, .clipboardContent,
            .applicationUsage, .webcamCapture, .microphoneRecording,
            .passwordCapture, .bankingData
        ],
        transmissionMethod: .covert,
        visibilityLevel: .invisible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: true,
        requiresKernelExtension: false,
        typicalUseCase: "Stalking, unauthorized surveillance",
        legalInWorkplace: false,
        knownDataBreaches: true,
        websiteURL: nil
    ),

    MonitoringSoftwareProfile(
        name: "FlexiSpy",
        vendor: "Vervata",
        category: .stalkerware,
        description: "Advanced commercial spyware with call interception and remote control",
        bundleIdentifiers: ["com.flexispy.agent", "com.yourapp.service"],
        processNames: ["flexispy", "syncservice", "fsservice", "flexiservice", "sysd"],
        filePaths: [
            "/Library/.flexispy",
            "/var/tmp/.fservice",
            "/private/var/.flexispy",
            "/Library/Application Support/.syncdata"
        ],
        launchAgentPatterns: ["com.flexispy", "com.sync.", ".flex"],
        networkEndpoints: ["*.flexispy.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .screenshots, .screenRecording, .gpsLocation,
            .browserHistory, .chatMessages, .socialMedia, .emailContent,
            .clipboardContent, .applicationUsage, .webcamCapture,
            .microphoneRecording, .passwordCapture, .bankingData,
            .remoteControl, .audioCapture
        ],
        transmissionMethod: .covert,
        visibilityLevel: .invisible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: true,
        requiresKernelExtension: true,
        typicalUseCase: "Advanced stalking, corporate espionage",
        legalInWorkplace: false,
        knownDataBreaches: true,
        websiteURL: nil
    ),

    MonitoringSoftwareProfile(
        name: "Cocospy",
        vendor: "Cocospy",
        category: .stalkerware,
        description: "Commercial stalkerware marketed as phone monitoring",
        bundleIdentifiers: ["com.cocospy.service", "com.cocospy.agent"],
        processNames: ["cocospy", "ccservice", "cocosync"],
        filePaths: [
            "/Library/.cocospy",
            "/var/tmp/.ccs",
            "/private/var/.cocospy"
        ],
        launchAgentPatterns: ["com.cocospy", ".coco"],
        networkEndpoints: ["*.cocospy.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .gpsLocation, .browserHistory, .chatMessages,
            .socialMedia, .clipboardContent, .applicationUsage, .screenshots
        ],
        transmissionMethod: .covert,
        visibilityLevel: .invisible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Stalking",
        legalInWorkplace: false,
        knownDataBreaches: true,
        websiteURL: nil
    ),

    MonitoringSoftwareProfile(
        name: "XNSPY",
        vendor: "XNSPY",
        category: .stalkerware,
        description: "Commercial spyware with comprehensive monitoring capabilities",
        bundleIdentifiers: ["com.xnspy.service", "com.xnspy.agent"],
        processNames: ["xnspy", "xnservice", "xnsync"],
        filePaths: [
            "/Library/.xnspy",
            "/var/tmp/.xns",
            "/private/var/.xnspy"
        ],
        launchAgentPatterns: ["com.xnspy", ".xns"],
        networkEndpoints: ["*.xnspy.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .screenshots, .gpsLocation, .browserHistory,
            .chatMessages, .socialMedia, .emailContent, .clipboardContent,
            .applicationUsage, .webcamCapture, .microphoneRecording, .remoteControl
        ],
        transmissionMethod: .covert,
        visibilityLevel: .invisible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: true,
        requiresKernelExtension: false,
        typicalUseCase: "Stalking, unauthorized surveillance",
        legalInWorkplace: false,
        knownDataBreaches: false,
        websiteURL: nil
    ),

    MonitoringSoftwareProfile(
        name: "Hoverwatch",
        vendor: "Refog",
        category: .stalkerware,
        description: "Invisible phone and computer tracker",
        bundleIdentifiers: ["com.hoverwatch.agent", "com.refog.agent"],
        processNames: ["hoverwatch", "hwservice", "refog", "rfgservice"],
        filePaths: [
            "/Library/Application Support/.hw",
            "/Library/.hoverwatch",
            "/private/var/.hwatch"
        ],
        launchAgentPatterns: ["com.hoverwatch", "com.refog", ".hw"],
        networkEndpoints: ["*.hoverwatch.com", "*.refog.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .screenshots, .gpsLocation, .browserHistory,
            .chatMessages, .socialMedia, .webcamCapture, .applicationUsage
        ],
        transmissionMethod: .covert,
        visibilityLevel: .invisible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Stalking",
        legalInWorkplace: false,
        knownDataBreaches: false,
        websiteURL: nil
    ),

    MonitoringSoftwareProfile(
        name: "Spyera",
        vendor: "Spyera",
        category: .stalkerware,
        description: "Premium spyware with advanced interception capabilities",
        bundleIdentifiers: ["com.spyera.agent", "com.spyera.service"],
        processNames: ["spyera", "seragent", "spyeraservice"],
        filePaths: [
            "/Library/.spyera",
            "/private/var/.spyera",
            "/Library/Application Support/.sera"
        ],
        launchAgentPatterns: ["com.spyera", ".sera"],
        networkEndpoints: ["*.spyera.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .screenshots, .screenRecording, .gpsLocation,
            .browserHistory, .chatMessages, .socialMedia, .emailContent,
            .clipboardContent, .webcamCapture, .microphoneRecording,
            .passwordCapture, .remoteControl, .audioCapture
        ],
        transmissionMethod: .covert,
        visibilityLevel: .invisible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: true,
        requiresKernelExtension: true,
        typicalUseCase: "Advanced stalking",
        legalInWorkplace: false,
        knownDataBreaches: false,
        websiteURL: nil
    ),

    MonitoringSoftwareProfile(
        name: "Spyic",
        vendor: "Spyic",
        category: .stalkerware,
        description: "Phone spy app with stealth mode",
        bundleIdentifiers: ["com.spyic.agent"],
        processNames: ["spyic", "spyicservice"],
        filePaths: [
            "/Library/.spyic",
            "/private/var/.spyic"
        ],
        launchAgentPatterns: ["com.spyic"],
        networkEndpoints: ["*.spyic.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .gpsLocation, .browserHistory, .chatMessages, .socialMedia,
            .applicationUsage, .screenshots
        ],
        transmissionMethod: .covert,
        visibilityLevel: .invisible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Stalking",
        legalInWorkplace: false,
        knownDataBreaches: true,
        websiteURL: nil
    ),

    MonitoringSoftwareProfile(
        name: "pcTattletale",
        vendor: "pcTattletale",
        category: .stalkerware,
        description: "Computer monitoring software often used without consent",
        bundleIdentifiers: ["com.pctattletale.agent"],
        processNames: ["pctattletale", "tattletale", "ptservice"],
        filePaths: [
            "/Library/Application Support/pcTattletale",
            "/Library/.pctattletale"
        ],
        launchAgentPatterns: ["com.pctattletale", "com.tattletale"],
        networkEndpoints: ["*.pctattletale.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .screenshots, .screenRecording, .applicationUsage,
            .browserHistory, .chatMessages, .emailContent
        ],
        transmissionMethod: .cloudPeriodic,
        visibilityLevel: .hidden,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Non-consensual monitoring",
        legalInWorkplace: false,
        knownDataBreaches: true,
        websiteURL: nil
    ),

    MonitoringSoftwareProfile(
        name: "WebWatcher",
        vendor: "Awareness Technologies",
        category: .stalkerware,
        description: "Computer and phone monitoring, often installed secretly",
        bundleIdentifiers: ["com.webwatcher.agent"],
        processNames: ["webwatcher", "wwagent", "wwservice"],
        filePaths: [
            "/Library/Application Support/WebWatcher",
            "/Library/.webwatcher"
        ],
        launchAgentPatterns: ["com.webwatcher"],
        networkEndpoints: ["*.webwatcher.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .screenshots, .browserHistory, .chatMessages,
            .socialMedia, .emailContent, .gpsLocation, .applicationUsage
        ],
        transmissionMethod: .cloudPeriodic,
        visibilityLevel: .hidden,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Parental monitoring / stalking",
        legalInWorkplace: false,
        knownDataBreaches: false,
        websiteURL: nil
    ),

    MonitoringSoftwareProfile(
        name: "KidLogger",
        vendor: "KidLogger.net",
        category: .stalkerware,
        description: "Keylogger disguised as parental control software",
        bundleIdentifiers: ["com.kidlogger.agent"],
        processNames: ["kidlogger", "klservice", "klagent"],
        filePaths: [
            "/Library/Application Support/KidLogger",
            "/Library/.kidlogger"
        ],
        launchAgentPatterns: ["com.kidlogger"],
        networkEndpoints: ["*.kidlogger.net"],
        registryKeys: [],
        dataCollectionTypes: [
            .keystrokes, .screenshots, .webcamCapture, .microphoneRecording,
            .applicationUsage, .browserHistory, .clipboardContent
        ],
        transmissionMethod: .cloudPeriodic,
        visibilityLevel: .hidden,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Keylogging, stalking",
        legalInWorkplace: false,
        knownDataBreaches: false,
        websiteURL: nil
    ),

    // ============================================================================
    // PARENTAL CONTROL SOFTWARE
    // ============================================================================

    MonitoringSoftwareProfile(
        name: "Qustodio",
        vendor: "Qustodio Technologies",
        category: .parentalControl,
        description: "Parental control with web filtering, time limits, and location tracking",
        bundleIdentifiers: ["com.qustodio.qustodioapp", "com.qustodio.agent"],
        processNames: ["Qustodio", "qustodio", "QustodioAgent", "qservice"],
        filePaths: [
            "/Applications/Qustodio.app",
            "/Library/Application Support/Qustodio",
            "/Library/Qustodio"
        ],
        launchAgentPatterns: ["com.qustodio"],
        networkEndpoints: ["*.qustodio.com", "api.qustodio.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .browserHistory, .browserSearches, .applicationUsage, .gpsLocation,
            .socialMedia, .chatMessages, .screenRecording, .idleTime
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: true,
        requiresKernelExtension: false,
        typicalUseCase: "Parental control for children",
        legalInWorkplace: false,
        knownDataBreaches: false,
        websiteURL: "https://www.qustodio.com"
    ),

    MonitoringSoftwareProfile(
        name: "Bark",
        vendor: "Bark Technologies",
        category: .parentalControl,
        description: "AI-powered content monitoring for children's safety",
        bundleIdentifiers: ["com.bark.desktop", "com.bark.agent"],
        processNames: ["Bark", "bark", "BarkAgent"],
        filePaths: [
            "/Applications/Bark.app",
            "/Library/Application Support/Bark"
        ],
        launchAgentPatterns: ["com.bark"],
        networkEndpoints: ["*.bark.us", "api.bark.us"],
        registryKeys: [],
        dataCollectionTypes: [
            .chatMessages, .socialMedia, .emailContent, .browserHistory,
            .applicationUsage
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Child safety monitoring",
        legalInWorkplace: false,
        knownDataBreaches: false,
        websiteURL: "https://www.bark.us"
    ),

    MonitoringSoftwareProfile(
        name: "Net Nanny",
        vendor: "Zift (ContentWatch)",
        category: .parentalControl,
        description: "Web filtering and parental control software",
        bundleIdentifiers: ["com.netnanny.client", "com.contentwatch.netnanny"],
        processNames: ["Net Nanny", "netnanny", "NetNannyClient"],
        filePaths: [
            "/Applications/Net Nanny.app",
            "/Library/Application Support/Net Nanny"
        ],
        launchAgentPatterns: ["com.netnanny", "com.contentwatch"],
        networkEndpoints: ["*.netnanny.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .browserHistory, .browserSearches, .applicationUsage,
            .gpsLocation, .socialMedia, .screenRecording
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: true,
        requiresKernelExtension: false,
        typicalUseCase: "Web filtering for families",
        legalInWorkplace: false,
        knownDataBreaches: false,
        websiteURL: "https://www.netnanny.com"
    ),

    MonitoringSoftwareProfile(
        name: "Norton Family",
        vendor: "Gen Digital (NortonLifeLock)",
        category: .parentalControl,
        description: "Parental control and supervision tools",
        bundleIdentifiers: ["com.symantec.nortonfamily", "com.norton.family"],
        processNames: ["Norton Family", "nortonfamily", "NFAgent"],
        filePaths: [
            "/Applications/Norton Family.app",
            "/Library/Application Support/Norton Family"
        ],
        launchAgentPatterns: ["com.symantec", "com.norton"],
        networkEndpoints: ["*.norton.com", "family.norton.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .browserHistory, .browserSearches, .applicationUsage,
            .gpsLocation, .idleTime
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: true,
        requiresKernelExtension: false,
        typicalUseCase: "Family web safety",
        legalInWorkplace: false,
        knownDataBreaches: false,
        websiteURL: "https://family.norton.com"
    ),

    MonitoringSoftwareProfile(
        name: "Kaspersky Safe Kids",
        vendor: "Kaspersky Lab",
        category: .parentalControl,
        description: "Parental control with location tracking",
        bundleIdentifiers: ["com.kaspersky.ksk", "com.kaspersky.safekids"],
        processNames: ["Kaspersky Safe Kids", "ksk", "SafeKids"],
        filePaths: [
            "/Applications/Kaspersky Safe Kids.app",
            "/Library/Application Support/Kaspersky/SafeKids"
        ],
        launchAgentPatterns: ["com.kaspersky"],
        networkEndpoints: ["*.kaspersky.com", "*.kaspersky-labs.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .browserHistory, .browserSearches, .applicationUsage,
            .gpsLocation, .socialMedia, .idleTime
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: true,
        requiresKernelExtension: false,
        typicalUseCase: "Child online safety",
        legalInWorkplace: false,
        knownDataBreaches: false,
        websiteURL: "https://www.kaspersky.com/safe-kids"
    ),

    MonitoringSoftwareProfile(
        name: "Screen Time (Apple)",
        vendor: "Apple Inc.",
        category: .parentalControl,
        description: "Built-in macOS parental controls",
        bundleIdentifiers: ["com.apple.ScreenTimeAgent", "com.apple.ScreenTime"],
        processNames: ["ScreenTimeAgent", "screentime"],
        filePaths: [
            "/System/Library/PrivateFrameworks/ScreenTime.framework"
        ],
        launchAgentPatterns: ["com.apple.ScreenTime"],
        networkEndpoints: ["*.apple.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .applicationUsage, .browserHistory, .idleTime
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: false,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Apple device management",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: nil
    ),

    // ============================================================================
    // ENTERPRISE MDM (MOBILE DEVICE MANAGEMENT)
    // ============================================================================

    MonitoringSoftwareProfile(
        name: "Jamf Pro",
        vendor: "Jamf",
        category: .enterpriseMDM,
        description: "Enterprise Apple device management with extensive control capabilities",
        bundleIdentifiers: ["com.jamfsoftware.jamf", "com.jamf.management.jamfAAD", "com.jamf.management.Jamf-Self-Service"],
        processNames: ["jamf", "JamfAgent", "JamfDaemon", "Self Service", "jamfHelper"],
        filePaths: [
            "/usr/local/jamf",
            "/Library/Application Support/JAMF",
            "/Applications/Self Service.app"
        ],
        launchAgentPatterns: ["com.jamf", "com.jamfsoftware"],
        networkEndpoints: ["*.jamfcloud.com", "*.jamf.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .installedSoftware, .systemInfo, .securityEvents, .gpsLocation,
            .networkConnections, .applicationUsage, .loginActivity,
            .fileModifications, .remoteControl
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Enterprise Mac management",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.jamf.com"
    ),

    MonitoringSoftwareProfile(
        name: "Kandji",
        vendor: "Kandji Inc.",
        category: .enterpriseMDM,
        description: "Modern Apple MDM with auto-patching and compliance",
        bundleIdentifiers: ["io.kandji.KandjiAgent", "io.kandji.agent"],
        processNames: ["Kandji", "kandji-agent", "KandjiAgent"],
        filePaths: [
            "/Library/Kandji",
            "/Library/Kandji/Kandji Agent.app"
        ],
        launchAgentPatterns: ["io.kandji"],
        networkEndpoints: ["*.kandji.io", "*.api.kandji.io"],
        registryKeys: [],
        dataCollectionTypes: [
            .installedSoftware, .systemInfo, .securityEvents,
            .applicationUsage, .loginActivity, .networkConnections,
            .remoteControl
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Apple fleet management",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.kandji.io"
    ),

    MonitoringSoftwareProfile(
        name: "Mosyle",
        vendor: "Mosyle Corporation",
        category: .enterpriseMDM,
        description: "Apple device management for business and education",
        bundleIdentifiers: ["com.mosyle.agent", "com.mosyle.business"],
        processNames: ["Mosyle", "mosyle", "MosyleAgent"],
        filePaths: [
            "/Library/Application Support/Mosyle",
            "/Applications/Mosyle Business.app"
        ],
        launchAgentPatterns: ["com.mosyle"],
        networkEndpoints: ["*.mosyle.com", "*.mosyleapi.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .installedSoftware, .systemInfo, .securityEvents, .gpsLocation,
            .applicationUsage, .loginActivity, .remoteControl
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Apple MDM for business/education",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.mosyle.com"
    ),

    MonitoringSoftwareProfile(
        name: "Microsoft Intune",
        vendor: "Microsoft Corporation",
        category: .enterpriseMDM,
        description: "Cloud-based unified endpoint management",
        bundleIdentifiers: ["com.microsoft.intune.agent", "com.microsoft.CompanyPortal"],
        processNames: ["IntuneMdmAgent", "Company Portal", "Microsoft Intune Agent"],
        filePaths: [
            "/Library/Intune",
            "/Applications/Company Portal.app"
        ],
        launchAgentPatterns: ["com.microsoft.intune"],
        networkEndpoints: ["*.microsoft.com", "*.manage.microsoft.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .installedSoftware, .systemInfo, .securityEvents,
            .networkConnections, .applicationUsage, .loginActivity,
            .vpnDetection
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Microsoft 365 device management",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.microsoft.com/intune"
    ),

    MonitoringSoftwareProfile(
        name: "VMware Workspace ONE",
        vendor: "VMware (Broadcom)",
        category: .enterpriseUEM,
        description: "Unified endpoint management platform",
        bundleIdentifiers: ["com.airwatch.mac.agent", "com.vmware.hub.mac"],
        processNames: ["Workspace ONE", "AirWatch", "awagent", "Hub"],
        filePaths: [
            "/Library/Application Support/AirWatch",
            "/Applications/Workspace ONE Intelligent Hub.app"
        ],
        launchAgentPatterns: ["com.airwatch", "com.vmware.hub"],
        networkEndpoints: ["*.awmdm.com", "*.workspaceone.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .installedSoftware, .systemInfo, .securityEvents, .gpsLocation,
            .networkConnections, .applicationUsage, .loginActivity,
            .remoteControl, .vpnDetection
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Enterprise unified endpoint management",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.vmware.com/products/workspace-one.html"
    ),

    MonitoringSoftwareProfile(
        name: "Hexnode",
        vendor: "Mitsogo Inc.",
        category: .enterpriseMDM,
        description: "Unified endpoint management for all platforms",
        bundleIdentifiers: ["com.hexnode.mdm", "com.hexnode.agent"],
        processNames: ["Hexnode", "hexnode", "HexnodeAgent"],
        filePaths: [
            "/Library/Application Support/Hexnode",
            "/Applications/Hexnode MDM.app"
        ],
        launchAgentPatterns: ["com.hexnode"],
        networkEndpoints: ["*.hexnode.com", "*.hexnodemdm.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .installedSoftware, .systemInfo, .securityEvents, .gpsLocation,
            .applicationUsage, .loginActivity, .remoteControl
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Multi-platform device management",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.hexnode.com"
    ),

    MonitoringSoftwareProfile(
        name: "Addigy",
        vendor: "Addigy Inc.",
        category: .enterpriseMDM,
        description: "Cloud-based Apple device management",
        bundleIdentifiers: ["com.addigy.agent"],
        processNames: ["Addigy", "addigy-agent"],
        filePaths: [
            "/Library/Addigy",
            "/Library/Application Support/Addigy"
        ],
        launchAgentPatterns: ["com.addigy"],
        networkEndpoints: ["*.addigy.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .installedSoftware, .systemInfo, .securityEvents,
            .applicationUsage, .loginActivity, .remoteControl
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Apple MSP device management",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.addigy.com"
    ),

    MonitoringSoftwareProfile(
        name: "SimpleMDM",
        vendor: "SimpleMDM (PDQ.com)",
        category: .enterpriseMDM,
        description: "Simple Apple device management",
        bundleIdentifiers: ["com.simplemdm.agent"],
        processNames: ["SimpleMDM", "simplemdm"],
        filePaths: [
            "/Library/SimpleMDM"
        ],
        launchAgentPatterns: ["com.simplemdm"],
        networkEndpoints: ["*.simplemdm.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .installedSoftware, .systemInfo, .applicationUsage, .loginActivity
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "SMB Apple device management",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://simplemdm.com"
    ),

    MonitoringSoftwareProfile(
        name: "Fleetsmith (Apple)",
        vendor: "Apple Inc.",
        category: .enterpriseMDM,
        description: "Apple-acquired device management (now part of Apple Business Manager)",
        bundleIdentifiers: ["com.fleetsmith.agent"],
        processNames: ["Fleetsmith", "fleetsmith"],
        filePaths: [
            "/Library/Fleetsmith"
        ],
        launchAgentPatterns: ["com.fleetsmith"],
        networkEndpoints: ["*.fleetsmith.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .installedSoftware, .systemInfo, .securityEvents, .applicationUsage
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Apple device management",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: nil
    ),

    // ============================================================================
    // DATA LOSS PREVENTION (DLP)
    // ============================================================================

    MonitoringSoftwareProfile(
        name: "Symantec DLP",
        vendor: "Broadcom (Symantec)",
        category: .enterpriseDLP,
        description: "Enterprise data loss prevention with content inspection",
        bundleIdentifiers: ["com.symantec.dlp.agent"],
        processNames: ["SymantecDLP", "sdlpagent", "DLPAgent"],
        filePaths: [
            "/Library/Application Support/Symantec/DLP",
            "/opt/Symantec/DataLossPrevention"
        ],
        launchAgentPatterns: ["com.symantec.dlp"],
        networkEndpoints: ["*.symantec.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .fileTransfers, .fileModifications, .emailContent, .emailMetadata,
            .clipboardContent, .printActivity, .usbActivity, .cloudStorage,
            .networkTraffic, .sslInspection
        ],
        transmissionMethod: .localServer,
        visibilityLevel: .configurable,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: true,
        requiresKernelExtension: true,
        typicalUseCase: "Enterprise data protection",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.broadcom.com/products/cyber-security/information-protection/data-loss-prevention"
    ),

    MonitoringSoftwareProfile(
        name: "Digital Guardian",
        vendor: "Fortra (Digital Guardian)",
        category: .enterpriseDLP,
        description: "Data protection platform with endpoint DLP",
        bundleIdentifiers: ["com.digitalguardian.agent"],
        processNames: ["dgagent", "DigitalGuardian", "dgservice"],
        filePaths: [
            "/Library/Application Support/Digital Guardian",
            "/opt/digitalguardian"
        ],
        launchAgentPatterns: ["com.digitalguardian"],
        networkEndpoints: ["*.digitalguardian.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .fileTransfers, .fileModifications, .emailContent, .clipboardContent,
            .printActivity, .usbActivity, .cloudStorage, .networkTraffic,
            .applicationUsage, .keystrokes
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .hidden,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: true,
        interceptsSSL: true,
        requiresKernelExtension: true,
        typicalUseCase: "Data-centric security",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.digitalguardian.com"
    ),

    MonitoringSoftwareProfile(
        name: "Forcepoint DLP",
        vendor: "Forcepoint",
        category: .enterpriseDLP,
        description: "Human-centric data loss prevention",
        bundleIdentifiers: ["com.forcepoint.dlp.agent", "com.websense.dlp"],
        processNames: ["ForcepointDLP", "fpagent", "websense"],
        filePaths: [
            "/Library/Application Support/Forcepoint",
            "/opt/forcepoint"
        ],
        launchAgentPatterns: ["com.forcepoint", "com.websense"],
        networkEndpoints: ["*.forcepoint.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .fileTransfers, .fileModifications, .emailContent, .emailMetadata,
            .clipboardContent, .printActivity, .usbActivity, .cloudStorage,
            .networkTraffic, .browserHistory, .sslInspection
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .configurable,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: true,
        requiresKernelExtension: true,
        typicalUseCase: "Enterprise DLP",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.forcepoint.com"
    ),

    MonitoringSoftwareProfile(
        name: "Code42 Incydr",
        vendor: "Code42 Software",
        category: .enterpriseDLP,
        description: "Insider risk management and data protection",
        bundleIdentifiers: ["com.code42.app", "com.crashplan.desktop"],
        processNames: ["Code42", "code42", "CrashPlan"],
        filePaths: [
            "/Library/Application Support/Code42",
            "/Applications/Code42.app"
        ],
        launchAgentPatterns: ["com.code42", "com.crashplan"],
        networkEndpoints: ["*.code42.com", "*.crashplan.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .fileTransfers, .fileModifications, .cloudStorage, .usbActivity,
            .applicationUsage, .browserHistory
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Insider risk detection",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.code42.com"
    ),

    // ============================================================================
    // REMOTE ACCESS TOOLS
    // ============================================================================

    MonitoringSoftwareProfile(
        name: "TeamViewer",
        vendor: "TeamViewer AG",
        category: .remoteAccess,
        description: "Remote desktop and support software",
        bundleIdentifiers: ["com.teamviewer.teamviewer", "com.teamviewer.teamviewer.host"],
        processNames: ["TeamViewer", "TeamViewer_Service", "teamviewerd"],
        filePaths: [
            "/Applications/TeamViewer.app",
            "/Library/Application Support/TeamViewer"
        ],
        launchAgentPatterns: ["com.teamviewer"],
        networkEndpoints: ["*.teamviewer.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenRecording, .remoteControl, .fileTransfers, .clipboardContent
        ],
        transmissionMethod: .p2p,
        visibilityLevel: .visible,
        requiresAdminInstall: false,
        canBeRemovedByUser: true,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Remote support and access",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.teamviewer.com"
    ),

    MonitoringSoftwareProfile(
        name: "AnyDesk",
        vendor: "AnyDesk Software GmbH",
        category: .remoteAccess,
        description: "Fast remote desktop application",
        bundleIdentifiers: ["com.philandro.anydesk"],
        processNames: ["AnyDesk", "anydesk"],
        filePaths: [
            "/Applications/AnyDesk.app"
        ],
        launchAgentPatterns: ["com.anydesk", "com.philandro"],
        networkEndpoints: ["*.anydesk.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenRecording, .remoteControl, .fileTransfers, .clipboardContent
        ],
        transmissionMethod: .p2p,
        visibilityLevel: .visible,
        requiresAdminInstall: false,
        canBeRemovedByUser: true,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Remote desktop access",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://anydesk.com"
    ),

    MonitoringSoftwareProfile(
        name: "LogMeIn",
        vendor: "GoTo (LogMeIn)",
        category: .remoteAccess,
        description: "Remote access and support platform",
        bundleIdentifiers: ["com.logmein.logmein", "com.logmein.LogMeInClient"],
        processNames: ["LogMeIn", "logmein", "LogMeInClient"],
        filePaths: [
            "/Applications/LogMeIn.app",
            "/Library/Application Support/LogMeIn"
        ],
        launchAgentPatterns: ["com.logmein"],
        networkEndpoints: ["*.logmein.com", "*.logme.in"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenRecording, .remoteControl, .fileTransfers
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Enterprise remote access",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.logmein.com"
    ),

    MonitoringSoftwareProfile(
        name: "Splashtop",
        vendor: "Splashtop Inc.",
        category: .remoteAccess,
        description: "Remote access and support solution",
        bundleIdentifiers: ["com.splashtop.streamer", "com.splashtop.business"],
        processNames: ["Splashtop Streamer", "splashtop", "SplashtopStreamer"],
        filePaths: [
            "/Applications/Splashtop Streamer.app",
            "/Library/Application Support/Splashtop"
        ],
        launchAgentPatterns: ["com.splashtop"],
        networkEndpoints: ["*.splashtop.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenRecording, .remoteControl, .fileTransfers
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: false,
        canBeRemovedByUser: true,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Remote desktop access",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.splashtop.com"
    ),

    MonitoringSoftwareProfile(
        name: "ConnectWise Control (ScreenConnect)",
        vendor: "ConnectWise",
        category: .remoteAccess,
        description: "Remote support and access platform for MSPs",
        bundleIdentifiers: ["com.screenconnect.client"],
        processNames: ["ScreenConnect", "ConnectWiseControl"],
        filePaths: [
            "/opt/connectwisecontrol",
            "/Library/Application Support/ScreenConnect"
        ],
        launchAgentPatterns: ["com.screenconnect", "com.connectwise"],
        networkEndpoints: ["*.screenconnect.com", "*.connectwise.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenRecording, .remoteControl, .fileTransfers, .clipboardContent
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .systemTray,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "MSP remote support",
        legalInWorkplace: true,
        knownDataBreaches: true,
        websiteURL: "https://www.connectwise.com/software/control"
    ),

    MonitoringSoftwareProfile(
        name: "BeyondTrust Remote Support",
        vendor: "BeyondTrust",
        category: .remoteAccess,
        description: "Secure remote support for enterprises",
        bundleIdentifiers: ["com.bomgar.bomgar", "com.beyondtrust.rs"],
        processNames: ["Bomgar", "BeyondTrust", "bomgar-scc"],
        filePaths: [
            "/Library/Application Support/Bomgar",
            "/Library/Application Support/BeyondTrust"
        ],
        launchAgentPatterns: ["com.bomgar", "com.beyondtrust"],
        networkEndpoints: ["*.bomgar.com", "*.beyondtrust.com"],
        registryKeys: [],
        dataCollectionTypes: [
            .screenRecording, .remoteControl, .fileTransfers, .clipboardContent,
            .keystrokes
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: false,
        typicalUseCase: "Enterprise privileged remote access",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.beyondtrust.com"
    ),

    // ============================================================================
    // ENDPOINT SECURITY / EDR
    // ============================================================================

    MonitoringSoftwareProfile(
        name: "CrowdStrike Falcon",
        vendor: "CrowdStrike",
        category: .securitySoftware,
        description: "Cloud-native endpoint protection platform",
        bundleIdentifiers: ["com.crowdstrike.falcon.Agent"],
        processNames: ["falcond", "falcon-sensor", "CSFalconContainer"],
        filePaths: [
            "/Library/CS",
            "/Applications/Falcon.app"
        ],
        launchAgentPatterns: ["com.crowdstrike"],
        networkEndpoints: ["*.crowdstrike.com", "*.falconcloud.io"],
        registryKeys: [],
        dataCollectionTypes: [
            .applicationUsage, .fileModifications, .networkConnections,
            .securityEvents, .installedSoftware, .loginActivity
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .systemTray,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: true,
        typicalUseCase: "Endpoint detection and response",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.crowdstrike.com"
    ),

    MonitoringSoftwareProfile(
        name: "Carbon Black (VMware)",
        vendor: "VMware (Broadcom)",
        category: .securitySoftware,
        description: "Endpoint security and threat hunting",
        bundleIdentifiers: ["com.carbonblack.defense", "com.vmware.carbonblack"],
        processNames: ["cbagentd", "cbdaemon", "CarbonBlack"],
        filePaths: [
            "/Applications/VMware Carbon Black Cloud",
            "/Library/Application Support/com.vmware.carbonblack"
        ],
        launchAgentPatterns: ["com.carbonblack", "com.vmware.carbonblack"],
        networkEndpoints: ["*.carbonblack.io", "*.confer.net"],
        registryKeys: [],
        dataCollectionTypes: [
            .applicationUsage, .fileModifications, .networkConnections,
            .securityEvents, .installedSoftware
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .systemTray,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: true,
        typicalUseCase: "Endpoint protection",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.carbonblack.com"
    ),

    MonitoringSoftwareProfile(
        name: "SentinelOne",
        vendor: "SentinelOne",
        category: .securitySoftware,
        description: "AI-powered endpoint protection platform",
        bundleIdentifiers: ["com.sentinelone.sentinelagent"],
        processNames: ["SentinelAgent", "sentineld"],
        filePaths: [
            "/Library/Sentinel",
            "/Applications/SentinelOne"
        ],
        launchAgentPatterns: ["com.sentinelone"],
        networkEndpoints: ["*.sentinelone.net"],
        registryKeys: [],
        dataCollectionTypes: [
            .applicationUsage, .fileModifications, .networkConnections,
            .securityEvents, .installedSoftware
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .systemTray,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: true,
        typicalUseCase: "Next-gen antivirus and EDR",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.sentinelone.com"
    ),

    MonitoringSoftwareProfile(
        name: "Microsoft Defender for Endpoint",
        vendor: "Microsoft Corporation",
        category: .securitySoftware,
        description: "Enterprise endpoint security from Microsoft",
        bundleIdentifiers: ["com.microsoft.wdav", "com.microsoft.dlp.daemon"],
        processNames: ["wdavdaemon", "Microsoft Defender"],
        filePaths: [
            "/Library/Application Support/Microsoft Defender",
            "/Applications/Microsoft Defender.app"
        ],
        launchAgentPatterns: ["com.microsoft.wdav", "com.microsoft.defender"],
        networkEndpoints: ["*.microsoft.com", "*.windows.net"],
        registryKeys: [],
        dataCollectionTypes: [
            .applicationUsage, .fileModifications, .networkConnections,
            .securityEvents, .installedSoftware, .browserHistory
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: false,
        requiresKernelExtension: true,
        typicalUseCase: "Enterprise endpoint protection",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.microsoft.com/security/business/endpoint-security/microsoft-defender-endpoint"
    ),

    MonitoringSoftwareProfile(
        name: "Sophos Endpoint",
        vendor: "Sophos Ltd",
        category: .securitySoftware,
        description: "Endpoint protection with EDR capabilities",
        bundleIdentifiers: ["com.sophos.endpoint", "com.sophos.sav"],
        processNames: ["SophosScanD", "SophosServiceManager", "SophosAgent"],
        filePaths: [
            "/Library/Sophos Anti-Virus",
            "/Library/Application Support/Sophos"
        ],
        launchAgentPatterns: ["com.sophos"],
        networkEndpoints: ["*.sophos.com", "*.sophosxl.net"],
        registryKeys: [],
        dataCollectionTypes: [
            .applicationUsage, .fileModifications, .networkConnections,
            .securityEvents, .browserHistory, .sslInspection
        ],
        transmissionMethod: .cloudRealtime,
        visibilityLevel: .visible,
        requiresAdminInstall: true,
        canBeRemovedByUser: false,
        hasStealthMode: false,
        interceptsSSL: true,
        requiresKernelExtension: true,
        typicalUseCase: "Endpoint security",
        legalInWorkplace: true,
        knownDataBreaches: false,
        websiteURL: "https://www.sophos.com"
    ),
]

// MARK: - Database Query Functions

func findSoftwareByProcess(_ processName: String) -> [MonitoringSoftwareProfile] {
    let lower = processName.lowercased()
    return monitoringSoftwareDatabase.filter { profile in
        profile.processNames.contains { $0.lowercased().contains(lower) || lower.contains($0.lowercased()) }
    }
}

func findSoftwareByPath(_ path: String) -> [MonitoringSoftwareProfile] {
    return monitoringSoftwareDatabase.filter { profile in
        profile.filePaths.contains { path.lowercased().contains($0.lowercased()) }
    }
}

func findSoftwareByBundleId(_ bundleId: String) -> [MonitoringSoftwareProfile] {
    let lower = bundleId.lowercased()
    return monitoringSoftwareDatabase.filter { profile in
        profile.bundleIdentifiers.contains { $0.lowercased() == lower }
    }
}

func getSoftwareByCategory(_ category: MonitoringCategory) -> [MonitoringSoftwareProfile] {
    return monitoringSoftwareDatabase.filter { $0.category == category }
}

func getDataTypesForSoftware(_ name: String) -> [DataCollectionType] {
    guard let profile = monitoringSoftwareDatabase.first(where: { $0.name.lowercased() == name.lowercased() }) else {
        return []
    }
    return profile.dataCollectionTypes
}
