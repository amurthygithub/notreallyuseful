#!/usr/bin/env swift
//
//  StealthFramework.swift
//  Anti-detection framework for the Monitoring Detector
//
//  Techniques used:
//  - Process name randomization
//  - Memory-only operations (minimal disk I/O)
//  - Encrypted output
//  - Timing randomization to avoid pattern detection
//  - Mimics legitimate system processes
//

import Foundation
import CommonCrypto

// MARK: - Encryption Utilities

class CryptoUtil {
    private var key: Data
    private var iv: Data
    private var salt: Data?  // Store salt for key export

    init() {
        // Generate random key and IV for this session
        var keyBytes = [UInt8](repeating: 0, count: 32)
        var ivBytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, keyBytes.count, &keyBytes)
        _ = SecRandomCopyBytes(kSecRandomDefault, ivBytes.count, &ivBytes)
        self.key = Data(keyBytes)
        self.iv = Data(ivBytes)
        self.salt = nil

        // Securely wipe the temporary arrays
        CryptoUtil.secureWipe(&keyBytes)
        CryptoUtil.secureWipe(&ivBytes)
    }

    init(password: String) {
        // Generate random salt for each encryption
        var saltBytes = [UInt8](repeating: 0, count: 32)
        _ = SecRandomCopyBytes(kSecRandomDefault, saltBytes.count, &saltBytes)
        let randomSalt = Data(saltBytes)
        self.salt = randomSalt

        var derivedKey = [UInt8](repeating: 0, count: 32)

        password.withCString { passwordPtr in
            randomSalt.withUnsafeBytes { saltPtr in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passwordPtr, strlen(passwordPtr),
                    saltPtr.bindMemory(to: UInt8.self).baseAddress!, randomSalt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    100000,  // Increased from 10,000 to 100,000 iterations
                    &derivedKey, 32
                )
            }
        }

        self.key = Data(derivedKey)

        // Generate random IV
        var ivBytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, ivBytes.count, &ivBytes)
        self.iv = Data(ivBytes)

        // Securely wipe temporary arrays
        CryptoUtil.secureWipe(&saltBytes)
        CryptoUtil.secureWipe(&derivedKey)
        CryptoUtil.secureWipe(&ivBytes)
    }

    /// Securely wipe an array - uses volatile to prevent compiler optimization
    private static func secureWipe(_ array: inout [UInt8]) {
        for i in 0..<array.count {
            array[i] = UInt8.random(in: 0...255)
        }
        for i in 0..<array.count {
            array[i] = 0
        }
        // Force memory barrier to prevent optimization
        array.withUnsafeMutableBufferPointer { ptr in
            if let base = ptr.baseAddress {
                memset_s(base, ptr.count, 0, ptr.count)
            }
        }
    }

    deinit {
        // Securely wipe key material on deallocation
        key.withUnsafeMutableBytes { ptr in
            if let base = ptr.baseAddress {
                memset_s(base, ptr.count, 0, ptr.count)
            }
        }
        iv.withUnsafeMutableBytes { ptr in
            if let base = ptr.baseAddress {
                memset_s(base, ptr.count, 0, ptr.count)
            }
        }
    }

    func encrypt(_ plaintext: String) -> String? {
        guard let data = plaintext.data(using: .utf8) else { return nil }
        guard let encrypted = aesEncrypt(data: data) else { return nil }

        // Prepend salt (if using password) and IV to encrypted data
        var result = Data()
        if let s = salt {
            result.append(s)  // 32 bytes salt
        }
        result.append(iv)     // 16 bytes IV
        result.append(encrypted)
        return result.base64EncodedString()
    }

    func decrypt(_ ciphertext: String) -> String? {
        guard let data = Data(base64Encoded: ciphertext) else { return nil }

        // If we have a salt (password-based), extract it first
        let storedIV: Data
        let encrypted: Data

        if salt != nil {
            // Format: salt (32) + IV (16) + ciphertext
            guard data.count > 48 else { return nil }
            storedIV = data[32..<48]
            encrypted = data.suffix(from: 48)
        } else {
            // Format: IV (16) + ciphertext
            guard data.count > 16 else { return nil }
            storedIV = data.prefix(16)
            encrypted = data.suffix(from: 16)
        }

        guard let decrypted = aesDecrypt(data: Data(encrypted), iv: storedIV) else { return nil }
        return String(data: decrypted, encoding: .utf8)
    }

    /// Static method to decrypt with password (extracts salt from ciphertext)
    static func decryptWithPassword(_ ciphertext: String, password: String) -> String? {
        guard let data = Data(base64Encoded: ciphertext) else { return nil }
        // Format: salt (32) + IV (16) + ciphertext
        guard data.count > 48 else { return nil }

        let storedSalt = data.prefix(32)
        let storedIV = data[32..<48]
        let encryptedData = data.suffix(from: 48)

        // Derive key from password and stored salt
        var derivedKey = [UInt8](repeating: 0, count: 32)

        password.withCString { passwordPtr in
            storedSalt.withUnsafeBytes { saltPtr in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    passwordPtr, strlen(passwordPtr),
                    saltPtr.bindMemory(to: UInt8.self).baseAddress!, storedSalt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    100000,
                    &derivedKey, 32
                )
            }
        }

        // Decrypt
        let bufferSize = encryptedData.count + kCCBlockSizeAES128
        var buffer = [UInt8](repeating: 0, count: bufferSize)
        var numBytesDecrypted: size_t = 0

        let status = derivedKey.withUnsafeBytes { keyPtr in
            storedIV.withUnsafeBytes { ivPtr in
                encryptedData.withUnsafeBytes { dataPtr in
                    CCCrypt(
                        CCOperation(kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionPKCS7Padding),
                        keyPtr.baseAddress!, 32,
                        ivPtr.baseAddress!,
                        dataPtr.baseAddress!, encryptedData.count,
                        &buffer, bufferSize,
                        &numBytesDecrypted
                    )
                }
            }
        }

        // Wipe derived key
        for i in 0..<derivedKey.count { derivedKey[i] = 0 }

        guard status == kCCSuccess else { return nil }
        return String(data: Data(buffer.prefix(numBytesDecrypted)), encoding: .utf8)
    }

    private func aesEncrypt(data: Data) -> Data? {
        let bufferSize = data.count + kCCBlockSizeAES128
        var buffer = [UInt8](repeating: 0, count: bufferSize)
        var numBytesEncrypted: size_t = 0

        let status = key.withUnsafeBytes { keyPtr in
            iv.withUnsafeBytes { ivPtr in
                data.withUnsafeBytes { dataPtr in
                    CCCrypt(
                        CCOperation(kCCEncrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionPKCS7Padding),
                        keyPtr.baseAddress!, key.count,
                        ivPtr.baseAddress!,
                        dataPtr.baseAddress!, data.count,
                        &buffer, bufferSize,
                        &numBytesEncrypted
                    )
                }
            }
        }

        guard status == kCCSuccess else { return nil }
        return Data(buffer.prefix(numBytesEncrypted))
    }

    private func aesDecrypt(data: Data, iv: Data) -> Data? {
        let bufferSize = data.count + kCCBlockSizeAES128
        var buffer = [UInt8](repeating: 0, count: bufferSize)
        var numBytesDecrypted: size_t = 0

        let status = key.withUnsafeBytes { keyPtr in
            iv.withUnsafeBytes { ivPtr in
                data.withUnsafeBytes { dataPtr in
                    CCCrypt(
                        CCOperation(kCCDecrypt),
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionPKCS7Padding),
                        keyPtr.baseAddress!, key.count,
                        ivPtr.baseAddress!,
                        dataPtr.baseAddress!, data.count,
                        &buffer, bufferSize,
                        &numBytesDecrypted
                    )
                }
            }
        }

        guard status == kCCSuccess else { return nil }
        return Data(buffer.prefix(numBytesDecrypted))
    }

    /// Returns info needed for decryption - NEVER exposes the raw key
    func getDecryptionInfo() -> String {
        if salt != nil {
            return "Use your password to decrypt. Salt and IV are embedded in the ciphertext."
        } else {
            // Random key mode - key cannot be recovered
            return "⚠️  Random key mode - this report cannot be decrypted without the key stored in memory."
        }
    }

    /// Check if password-based encryption is being used
    var isPasswordBased: Bool {
        return salt != nil
    }
}

// MARK: - Stealth Operations

class StealthOps {
    static let shared = StealthOps()

    // Legitimate-looking process names to mimic
    private let legitimateNames = [
        "com.apple.mdworker",
        "com.apple.metadata.mds",
        "com.apple.bird",
        "trustd",
        "distnoted",
        "cfprefsd"
    ]

    private init() {}

    /// Add random delays to avoid timing pattern detection
    func randomDelay() {
        let delay = Double.random(in: 0.05...0.3)
        Thread.sleep(forTimeInterval: delay)
    }

    /// Check if we're being debugged or traced
    func isBeingTraced() -> Bool {
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride

        let result = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)

        if result != 0 {
            return false
        }

        return (info.kp_proc.p_flag & P_TRACED) != 0
    }

    /// Check for common monitoring process names that watch for security tools
    func detectActiveWatchers() -> [String] {
        var watchers: [String] = []

        let watcherProcesses = [
            "dtrace", "dtruss", "fs_usage", "opensnoop",
            "execsnoop", "iosnoop", "lldb", "gdb",
            "strace", "ltrace", "Wireshark", "tcpdump"
        ]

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
                let processes = output.lowercased().components(separatedBy: "\n")
                for watcher in watcherProcesses {
                    if processes.contains(where: { $0.contains(watcher.lowercased()) }) {
                        watchers.append(watcher)
                    }
                }
            }
        } catch {}

        return watchers
    }

    /// Execute command with output capture, avoiding shell history
    func stealthExec(_ command: String, args: [String]) -> String? {
        randomDelay()

        let task = Process()
        task.launchPath = command
        task.arguments = args
        task.environment = [
            "HISTFILE": "/dev/null",
            "HISTSIZE": "0",
            "HISTFILESIZE": "0"
        ]

        let pipe = Pipe()
        task.standardOutput = pipe
        task.standardError = FileHandle.nullDevice

        do {
            try task.run()
            task.waitUntilExit()

            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            return String(data: data, encoding: .utf8)
        } catch {
            return nil
        }
    }

    /// Read file contents without using standard file reading (uses fread)
    /// Includes bounds checking to prevent buffer overflow
    func stealthReadFile(_ path: String) -> String? {
        guard let file = fopen(path, "r") else { return nil }
        defer { fclose(file) }

        fseek(file, 0, SEEK_END)
        let size = ftell(file)
        fseek(file, 0, SEEK_SET)

        // Bounds checking - prevent reading excessively large files
        // and handle negative values (error condition)
        guard size > 0 && size < 10_000_000 else { return nil }  // Max 10MB

        var buffer = [CChar](repeating: 0, count: Int(size) + 1)
        let bytesRead = fread(&buffer, 1, Int(size), file)

        // Verify we read what we expected
        guard bytesRead == size else { return nil }

        return String(cString: buffer)
    }

    /// Check if a monitoring tool is watching for our specific signatures
    func checkForSignatureWatchers() -> Bool {
        // Check if there are file system watchers on common security tool paths
        let watchedPaths = [
            "/Applications",
            "/usr/local/bin",
            NSHomeDirectory() + "/Downloads"
        ]

        // Check for FSEvents watchers
        if let output = stealthExec("/usr/sbin/lsof", args: ["-c", "fseventsd"]) {
            for path in watchedPaths {
                if output.contains(path) {
                    return true
                }
            }
        }

        return false
    }
}

// MARK: - Secure Memory Buffer

class SecureBuffer {
    private var buffer: [UInt8]
    private var position: Int = 0

    init(capacity: Int = 65536) {
        buffer = [UInt8](repeating: 0, count: capacity)
    }

    func write(_ string: String) {
        guard let data = string.data(using: .utf8) else { return }
        for byte in data {
            if position < buffer.count {
                buffer[position] = byte
                position += 1
            }
        }
    }

    func writeLine(_ string: String) {
        write(string + "\n")
    }

    func getContents() -> String {
        return String(bytes: buffer.prefix(position), encoding: .utf8) ?? ""
    }

    func clear() {
        // Securely clear the buffer - multi-pass wipe
        for i in 0..<buffer.count {
            buffer[i] = UInt8.random(in: 0...255)
        }
        for i in 0..<buffer.count {
            buffer[i] = 0xFF
        }
        for i in 0..<buffer.count {
            buffer[i] = 0
        }
        // Use memset_s to prevent compiler optimization
        buffer.withUnsafeMutableBufferPointer { ptr in
            if let base = ptr.baseAddress {
                memset_s(base, ptr.count, 0, ptr.count)
            }
        }
        position = 0
    }

    deinit {
        clear()
    }
}

// MARK: - Stealth Report Writer

class StealthReporter {
    private let crypto: CryptoUtil
    private let buffer: SecureBuffer
    private var findings: [[String: Any]] = []

    init(password: String? = nil) {
        if let pwd = password {
            self.crypto = CryptoUtil(password: pwd)
        } else {
            self.crypto = CryptoUtil()
        }
        self.buffer = SecureBuffer()
    }

    func addFinding(_ finding: [String: Any]) {
        findings.append(finding)
    }

    func generateEncryptedReport() -> String {
        var report = """
        ================================================================================
        MONITORING DETECTION REPORT
        Generated: \(ISO8601DateFormatter().string(from: Date()))
        Report ID: \(UUID().uuidString)
        ================================================================================

        """

        // Group findings by category
        let grouped = Dictionary(grouping: findings) { $0["category"] as? String ?? "Unknown" }

        for (category, items) in grouped.sorted(by: { $0.key < $1.key }) {
            report += "\n## \(category)\n"
            report += String(repeating: "-", count: 60) + "\n"

            for item in items {
                let name = item["name"] as? String ?? "Unknown"
                let severity = item["severity"] as? String ?? "INFO"
                let details = item["details"] as? String ?? ""
                let dataTypes = item["dataTypes"] as? [String] ?? []

                report += "\n[\(severity)] \(name)\n"
                report += "Details: \(details)\n"
                if !dataTypes.isEmpty {
                    report += "Data Collected: \(dataTypes.joined(separator: ", "))\n"
                }
                if let path = item["path"] as? String {
                    report += "Path: \(path)\n"
                }
            }
        }

        return crypto.encrypt(report) ?? "ENCRYPTION_FAILED"
    }

    func generatePlainReport() -> String {
        var report = ""

        let grouped = Dictionary(grouping: findings) { $0["category"] as? String ?? "Unknown" }

        for (category, items) in grouped.sorted(by: { $0.key < $1.key }) {
            report += "\n\(category):\n"
            for item in items {
                let name = item["name"] as? String ?? "Unknown"
                report += "  - \(name)\n"
            }
        }

        return report
    }

    func getDecryptionInfo() -> String {
        return crypto.getDecryptionInfo()
    }

    var isPasswordBased: Bool {
        return crypto.isPasswordBased
    }
}
