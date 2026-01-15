# macOS Monitoring Software Detector

A defensive security tool to help you identify monitoring, surveillance, and spyware software on your Mac. This tool is designed for users who want to understand what software may be watching their activity.

## Two Versions Available

### 1. Basic Detector (`MonitoringDetector.swift`)
Simple, straightforward scanner for quick checks.

### 2. Stealth Detector (`StealthDetector/`)
Advanced version with anti-detection capabilities:

| Feature | Description |
|---------|-------------|
| **100% Offline** | Makes NO network connections - nothing transmitted |
| **Process Disguise** | Mimics Safari, Chrome, or system processes |
| **Encrypted Output** | AES-256 encrypted reports |
| **Memory Safe** | Securely wipes sensitive data from RAM |
| **Anti-Detection** | Randomized timing, disguised operations |
| **Comprehensive Database** | 60+ monitoring tools with full capability profiles |

---

## Quick Start

### Basic Detector
```bash
chmod +x run_detector.sh
./run_detector.sh
```

### Stealth Detector (Recommended)
```bash
chmod +x run_stealth_detector.sh
./run_stealth_detector.sh
```

---

## Stealth Detector Options

```
USAGE:
  ./run_stealth_detector.sh [options]

OPTIONS:
  --encrypted, -e     Output encrypted report (default)
  --plain, -p         Output plain text report
  --minimal, -m       Brief summary only
  --json, -j          JSON format for scripts
  --password <pwd>    Custom encryption password
  --disguise <type>   safari, chrome, firefox, system, spotlight
  --output <file>     Write to file
  --quiet, -q         Suppress progress messages

EXAMPLES:
  # Basic encrypted scan
  ./run_stealth_detector.sh

  # Custom password, save to file
  ./run_stealth_detector.sh --password "secret123" --output report.enc

  # Minimal output for scripts
  ./run_stealth_detector.sh --minimal --quiet

  # JSON output
  ./run_stealth_detector.sh --json -q
```

---

## What Data Is Being Collected?

The Stealth Detector identifies **what types of data** each monitoring tool collects:

### Input Monitoring
- Keystrokes (including passwords)
- Mouse activity
- Clipboard content

### Visual Capture
- Screenshots (periodic or continuous)
- Screen recording
- Webcam capture

### Audio
- Microphone recording
- System audio capture

### Communications
- Email content and metadata
- Chat/IM messages
- Social media activity

### Files & Network
- File transfers
- Cloud storage access
- USB device activity
- Network traffic
- Print jobs

### System & Location
- GPS/WiFi location
- Login/logout times
- Installed software
- Application usage

### High-Risk (Invasive)
- Password capture
- Banking/financial data
- SSL/TLS interception
- Remote control access

---

## Monitoring Software Database

The tool detects **60+ monitoring applications** across categories:

### Employee Monitoring (Enterprise)
| Software | Data Collected | Stealth Mode |
|----------|----------------|--------------|
| Teramind | Keystrokes, screenshots, screen recording, email, chat, files | Yes |
| ActivTrak | Screenshots, app usage, browser history, productivity | Yes |
| Veriato Cerebral | Keystrokes, screenshots, email, chat, webcam, passwords | Yes |
| InterGuard | Keystrokes, screenshots, email, chat, social media | Yes |
| Hubstaff | Screenshots, app usage, location, idle time | No |
| Time Doctor | Screenshots, webcam, app usage, browser history | Yes |
| DeskTime | Screenshots, app usage, browser history | Yes |
| Kickidler | Screen recording, keystrokes, app usage | Yes |
| StaffCop | Keystrokes, screenshots, webcam, microphone, network | Yes |
| CurrentWare | Browser history, screenshots, USB, print | Yes |

### Parental Control
| Software | Data Collected | SSL Intercept |
|----------|----------------|---------------|
| Qustodio | Browser, location, social media, screen recording | Yes |
| Bark | Chat, social media, email | No |
| Net Nanny | Browser, location, screen recording | Yes |
| Norton Family | Browser, location | Yes |
| Kaspersky Safe Kids | Browser, location, social media | Yes |

### Commercial Spyware / Stalkerware
| Software | Data Collected | Risk Level |
|----------|----------------|------------|
| mSpy | Keystrokes, location, browser, chat, webcam, mic, passwords | 🚨 CRITICAL |
| FlexiSpy | Everything + call interception, remote control | 🚨 CRITICAL |
| Cocospy | Keystrokes, location, browser, chat | 🚨 HIGH |
| XNSPY | Keystrokes, screenshots, location, webcam, mic | 🚨 HIGH |
| Hoverwatch | Keystrokes, screenshots, location, webcam | 🚨 HIGH |
| Spyera | Everything + audio recording | 🚨 CRITICAL |
| pcTattletale | Keystrokes, screenshots, screen recording | 🚨 HIGH |
| WebWatcher | Keystrokes, screenshots, chat, location | 🚨 HIGH |

### Enterprise MDM
| Software | Capabilities |
|----------|--------------|
| Jamf Pro | Software deployment, location, remote control, policy enforcement |
| Kandji | Patch management, compliance, remote control |
| Microsoft Intune | Configuration, compliance, conditional access |
| VMware Workspace ONE | Full device management, geofencing |
| Mosyle | App management, remote commands |
| Hexnode | Multi-platform UEM |

### Data Loss Prevention (DLP)
| Software | Capabilities |
|----------|--------------|
| Symantec DLP | File monitoring, email inspection, SSL interception |
| Digital Guardian | File tracking, clipboard, keystrokes |
| Forcepoint DLP | Network + endpoint DLP, SSL inspection |
| Code42 Incydr | Insider risk, file exfiltration detection |

### Endpoint Security (EDR)
| Software | What It Sees |
|----------|--------------|
| CrowdStrike Falcon | Process activity, file changes, network |
| SentinelOne | Behavioral analysis, file monitoring |
| Carbon Black | Process tracking, network connections |
| Microsoft Defender | File, network, browser activity |

### Remote Access
| Software | Concern Level |
|----------|---------------|
| TeamViewer | Medium - verify you installed it |
| AnyDesk | Medium - check for unauthorized access |
| LogMeIn | Medium - enterprise remote access |
| ConnectWise Control | High - often used by MSPs/attackers |

---

## Understanding Your Monitoring Profile

The Stealth Detector builds a complete **Monitoring Profile** showing:

### Privacy Score (0-100)
- **90-100**: Minimal monitoring detected
- **60-89**: Some monitoring present
- **40-59**: Significant monitoring
- **20-39**: Extensive surveillance
- **0-19**: Critical - comprehensive monitoring

### Risk Levels
| Level | Meaning |
|-------|---------|
| CRITICAL | Stalkerware detected - immediate action needed |
| HIGH | Extensive invasive monitoring |
| MEDIUM | Known monitoring software present |
| LOW | Minor monitoring indicators |
| MINIMAL | No significant concerns found |

---

## What To Do If You Find Something

### 🚨 Stalkerware/Spyware Detected
1. **DON'T panic or immediately remove it** - the operator may be notified
2. **Document everything** - screenshots, dates, evidence
3. **Assess your safety** - if domestic abuse situation, contact:
   - National Domestic Violence Hotline: 1-800-799-7233
   - Cyber Civil Rights Initiative: cybercivilrights.org
4. **Seek professional help** - consider contacting law enforcement
5. **Use a safe device** - access sensitive info from a trusted device

### ⚠️ Employee Monitoring on Work Device
1. **Check your employment agreement** - monitoring may be disclosed
2. **Contact HR/IT** - ask what's being monitored
3. **Use personal devices** - for private communications
4. **Understand the scope** - know what data is collected

### ℹ️ MDM Enrolled Device
If your device shows MDM enrollment:
- **Work device**: This is normal and expected
- **Personal device**: You may have enrolled in work MDM
- To see profiles: `System Preferences → Profiles`
- To check MDM status: `profiles status -type enrollment`

---

## How The Tool Protects Itself

### Process Disguise
The stealth detector can masquerade as:
- `com.apple.WebKit.WebContent` (Safari)
- `Google Chrome Helper`
- `plugin-container` (Firefox)
- `mdworker` (Spotlight)
- Other legitimate system processes

### Anti-Detection Measures
- **Randomized timing** - avoids pattern detection
- **No network calls** - nothing to intercept
- **Memory-only operation** - minimal disk artifacts
- **Secure memory wiping** - clears sensitive data
- **Tracer detection** - warns if being debugged

### Encrypted Output
- AES-256 encryption for reports
- Unique key per session
- Optional password protection

---

## Requirements

- macOS 10.15 (Catalina) or later
- Swift 5.0+ (Xcode Command Line Tools)

```bash
# Install if needed
xcode-select --install
```

---

## File Structure

```
notreallyuseful/
├── Sources/
│   ├── MonitoringDetector.swift      # Basic detector
│   ├── MonitoringDetectorGUI.swift   # SwiftUI GUI version
│   └── StealthDetector/
│       ├── Main.swift                # Stealth detector entry point
│       ├── StealthFramework.swift    # Anti-detection framework
│       ├── MonitoringDatabase.swift  # 60+ software profiles
│       └── MonitoringProfileAnalyzer.swift  # Profile builder
├── run_detector.sh                   # Basic detector runner
├── run_stealth_detector.sh           # Stealth detector runner
└── README.md
```

---

## Additional Resources

### Free macOS Security Tools
- **[KnockKnock](https://objective-see.org/products/knockknock.html)** - Persistence scanner
- **[BlockBlock](https://objective-see.org/products/blockblock.html)** - Persistence monitor
- **[LuLu](https://objective-see.org/products/lulu.html)** - Firewall
- **[OverSight](https://objective-see.org/products/oversight.html)** - Webcam/mic monitor
- **[ReiKey](https://objective-see.org/products/reikey.html)** - Keylogger detector

### Manual Checks
```bash
# Check running processes
ps aux | grep -i "spy\|monitor\|track\|log"

# Check launch agents
ls -la /Library/LaunchAgents/
ls -la ~/Library/LaunchAgents/
ls -la /Library/LaunchDaemons/

# Check MDM enrollment
profiles status -type enrollment

# Check network connections
lsof -i -P -n | grep ESTABLISHED

# Check kernel extensions
kextstat | grep -v com.apple

# Check system extensions
systemextensionsctl list
```

---

## Legal Notice

This tool is for **defensive security on your own devices**:
- ✅ Your personal devices
- ✅ Devices you own and administer
- ✅ With proper authorization

Using on devices you don't own may violate computer fraud laws.

---

## Disclaimer

This tool is provided "as is" without warranty. Detection capabilities depend on software sophistication and system configuration. No tool can detect all possible monitoring software. Always combine automated scans with manual security checks.

---

## License

MIT License - Free for personal and commercial use.
