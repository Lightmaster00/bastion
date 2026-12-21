# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use
[**Report a vulnerability**](../../security/advisories/new) on the *Security* tab of this
repository, which reaches the maintainer privately. Include what an attacker could do, the steps to
reproduce it and the version of Bastion (*About* in the menu).

You should get an answer within a week. Once a fix is released, the advisory is published with
credit to you, if you wish.

## Supported versions

Only the latest release gets fixes: the app updates itself, so please update before reporting.

## What Bastion does with your data

- Permissions: *Full Disk Access* (so scans can read every folder); notifications for live alerts.
- Data: the quarantine folder and its settings stay on your Mac; VirusTotal lookups send only a file's SHA-256, with your own API key kept in the keychain.
- Updates are downloaded from this repository's GitHub releases and installed only if the new app
  is signed with the same certificate as the running one.
