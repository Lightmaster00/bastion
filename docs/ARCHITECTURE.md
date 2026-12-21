# How Bastion is built

Bastion is one Swift package (`Package.swift`): an executable target in `Sources/Bastion`
and its tests in `Tests/BastionTests`. `build.sh` turns the executable into a signed
`Bastion.app` with `Resources/Info.plist`.

## Source files

| File | Lines | Role |
|------|------:|------|
| `Checks.swift` | 139 | Security check: firewall, FileVault, SIP, Gatekeeper, automatic updates, XProtect version. |
| `Localization+Updates.swift` | 22 | Strings of the update prompts. |
| `Localization.swift` | 132 | Interface strings in English, French, Spanish, German and Japanese, picked from the system language. |
| `Model.swift` | 336 | App state: findings to decide about, quarantine, network connections, live protection. |
| `Persistence.swift` | 205 | Startup items: launch agents and daemons, browser extensions, system extensions, cron jobs, configuration profiles, with their signature. |
| `Prefs.swift` | 24 | Settings (live alerts…). |
| `Scanner.swift` | 290 | Malware scan (quick, full, folder): finds Mach-O binaries and scripts, reads code signatures, runs the YARA rules, moves hits to quarantine. |
| `Updater.swift` | 313 | In-app updates: reads the latest GitHub release, downloads the `.zip`, checks that the new app satisfies the running app's code-signing requirement, then swaps it in and relaunches. |
| `Util.swift` | 98 | Non-activating panels for alert cards and progress. |
| `Views.swift` | 513 | All screens (Overview, Scan, Startup items, Network, Security, Quarantine, Settings). |
| `Yara.swift` | 640 | A small YARA engine (lexer, parser, matcher) for Apple's XProtect rules plus Bastion's own; rules it does not understand are skipped and counted. |

## Tests

`swift test` runs `BastionTests.swift`. They cover the logic that runs without the
interface; screens are checked by hand.

## Continuous integration

- `.github/workflows/ci.yml`: on every push and pull request, builds the app and runs the tests on a Mac.
- `.github/workflows/release.yml`: on a push to `main` whose `CFBundleShortVersionString` has no
  release yet, tests, builds, signs and publishes `Bastion.dmg` (downloads) and `Bastion.zip`
  (in-app updates). Without the signing secrets it stops with a notice.

## Updates

`Updater.swift` reads the latest release of this repository, downloads the `.zip`, checks with
`codesign` that the new app satisfies the running app's designated requirement (same certificate),
then replaces the app and relaunches it.
