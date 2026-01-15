# macOS Monitoring Software Detector

A defensive security tool to help you identify monitoring, surveillance, and spyware software that may be installed on your Mac.

## Features

- **Known Software Detection**: Scans for 30+ known monitoring applications including:
  - Employee monitoring (Hubstaff, Time Doctor, ActivTrak, Teramind, etc.)
  - Parental control (Qustodio, Net Nanny, Bark, Norton Family, etc.)
  - Commercial spyware (mSpy, FlexiSpy, Cocospy, XNSPY, etc.)
  - Remote access tools (TeamViewer, AnyDesk, LogMeIn)
  - Enterprise MDM (Jamf, Kandji, Mosyle, Hexnode)

- **Process Scanning**: Checks running processes against known monitoring software signatures

- **Launch Agent/Daemon Scanner**: Examines startup items for persistence mechanisms

- **Hidden File Detection**: Finds suspicious hidden directories commonly used by spyware

- **MDM Enrollment Check**: Detects if your device is enrolled in Mobile Device Management

- **Network Activity Scanning**: Identifies network connections from monitoring software

- **Browser Extension Guidance**: Reminds you to check browser extensions manually

## Installation & Usage

### Quick Start (Command Line)

```bash
# Clone the repository
git clone https://github.com/yourusername/notreallyuseful.git
cd notreallyuseful

# Make the run script executable
chmod +x run_detector.sh

# Run the detector
./run_detector.sh
```

### Manual Execution

```bash
# Run directly with Swift (no compilation needed)
swift Sources/MonitoringDetector.swift

# Or compile for better performance
swiftc -O -o detector Sources/MonitoringDetector.swift
./detector
```

### GUI Version (macOS 11+)

```bash
# Run the SwiftUI GUI version
swift Sources/MonitoringDetectorGUI.swift
```

## Requirements

- macOS 10.15 (Catalina) or later
- Swift 5.0+ (included with Xcode or Xcode Command Line Tools)

Install command line tools if needed:
```bash
xcode-select --install
```

## Understanding Results

### Severity Levels

| Level | Icon | Meaning |
|-------|------|---------|
| **High** | 🔴 | Potentially unauthorized spyware - investigate immediately |
| **Medium** | 🟡 | Known monitoring software - verify if legitimate |
| **Low** | 🟢 | Minor concern - review when convenient |
| **Info** | ℹ️ | Informational - manual check recommended |

### What To Do If You Find Something

#### High Severity (Spyware)
1. **Document** - Take screenshots of findings
2. **Don't alert** - The software may notify its operator if tampered with
3. **Seek help** - Contact a security professional if needed
4. **Consider** - This may be evidence in legal matters

#### Medium Severity (Legitimate Monitoring)
1. **Identify source** - Did you or your employer install it?
2. **Check policies** - Review your employment agreement
3. **Ask IT** - If this is a work computer, monitoring may be expected
4. **Decide** - Determine if you're comfortable with the monitoring

#### Work Computers
If this is a company-owned device:
- MDM and monitoring software are often **expected and legitimate**
- Check your employment agreement and IT policies
- Contact HR/IT with questions about what's being monitored

## What This Tool Checks

### Processes
- Running processes matching known monitoring software
- Suspicious process names (keylog, spy, capture, etc.)

### File System
- Known installation paths for 30+ monitoring applications
- Launch Agents and Daemons in system and user directories
- Hidden directories in common spyware locations

### System Configuration
- MDM enrollment status
- Configuration profiles
- System extensions (network, endpoint security)

### Privacy Permissions (Manual Check Advised)
- Accessibility permissions
- Screen Recording permissions
- Input Monitoring permissions

## Limitations

This tool **cannot detect**:
- All possible monitoring software
- Hardware-based monitoring (keyboard loggers)
- Network-level monitoring (router/firewall logging)
- Well-hidden, sophisticated spyware
- Monitoring built into the OS

For comprehensive security:
1. Use this tool as a **starting point**
2. Manually check System Preferences → Security & Privacy → Privacy
3. Review Activity Monitor for unfamiliar processes
4. Consider professional security tools like [Objective-See](https://objective-see.org/)

## Additional Security Recommendations

### Free Tools from Objective-See
- **KnockKnock** - Shows persistently installed software
- **BlockBlock** - Monitors persistence mechanisms
- **LuLu** - Firewall to monitor network connections
- **OverSight** - Monitors mic and webcam access

### Manual Checks
1. **System Preferences → Security & Privacy → Privacy**
   - Review apps with Accessibility access
   - Check Screen Recording permissions
   - Check Input Monitoring permissions

2. **Activity Monitor**
   - Sort by CPU/Energy to find hidden processes
   - Look for unfamiliar process names

3. **Network Connections**
   ```bash
   lsof -i -P -n | grep ESTABLISHED
   ```

4. **Login Items**
   - System Preferences → Users & Groups → Login Items

## Legal Notice

This tool is intended for **defensive security purposes only**:
- Checking your own devices
- Devices you own and control
- With proper authorization

Using this tool on devices you don't own or without authorization may violate computer fraud laws.

## Contributing

Contributions are welcome! Please feel free to submit issues and pull requests for:
- Additional known monitoring software signatures
- Bug fixes and improvements
- Documentation updates

## License

MIT License - See LICENSE file for details.

## Disclaimer

This tool is provided "as is" without warranty. It may not detect all monitoring software, and detection capabilities vary based on software sophistication and system configuration. Always combine automated tools with manual security checks.
