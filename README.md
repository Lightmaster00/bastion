# Bastion

**Malware protection for your Mac, out in the open.**
Scans with Apple's own XProtect rules, watches everything that sets itself to start automatically,
shows which apps talk to the internet, checks your Mac's security settings, and can ask VirusTotal
about a file — sending only its fingerprint. For macOS 14+. Native (Swift, SwiftUI), **free and open source** (MIT).

**[Download Bastion](https://github.com/Lightmaster00/bastion/releases/latest/download/Bastion.dmg)** · [All releases](https://github.com/Lightmaster00/bastion/releases)

![Icon](Branding/icon-256.png)

## Features

- **Malware scan** (quick, full, or any folder): Mach-O binaries and scripts are checked against the YARA rules
  of **XProtect** that Apple keeps up to date on your Mac, plus a few generic rules of Bastion's own
  (download-and-run scripts, info-stealers). Bastion includes a small YARA engine written in Swift; rules it
  doesn't understand yet are skipped and counted, never guessed.
- **Quarantine**: detected items (the whole app when the file is inside one) are moved to an isolated folder
  and can't run; restore or delete them later.
- **Startup items** (like KnockKnock): launch agents and daemons with their program's signature (Apple,
  Developer ID, App Store, ad-hoc, unsigned, tampered), browser extensions (Chrome, Brave, Edge, Arc, Vivaldi,
  Firefox), system extensions, cron jobs, configuration profiles. Unsigned programs are flagged.
- **Live protection** (like BlockBlock): an alert the moment something adds a launch agent or daemon —
  *Keep* or *Remove*.
- **Network**: apps with open connections and where they go; an alert when an unsigned program connects.
- **Security check**: firewall, FileVault, System Integrity Protection, Gatekeeper, automatic security
  updates, XProtect version.
- **VirusTotal** (optional, free API key kept in your keychain): only the SHA-256 is sent, never the file.

Bastion is not a replacement for common sense: it finds what known rules describe. Give it *Full Disk Access*
so scans can read every folder.

## Development

```bash
./build.sh install   # build, install /Applications/Bastion.app and relaunch
./build.sh test      # automated tests
./build.sh setup-signing   # once: lets GitHub sign and publish releases by itself
```

## License

MIT
