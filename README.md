# 🛡 AegisGuard Antivirus 2.0 — Windows & Android

A full security suite: antivirus with a multi-million-signature database, cloud reputation, deep analysis, Process Guard, Ransomware Shield with file rollback, Web & email protection, firewall, password manager, identity monitoring, parental controls, anti-theft and self-protection.

## What's included (vs. Kaspersky / Norton)

| # | Capability | Windows | Android | Remaining gap vs. commercial suites |
|---|---|---|---|---|
| 1 | **Threat database** | Compiled on-disk database (millions of entries, low memory): abuse.ch MalwareBazaar *full* + *recent* feeds, **ClamAV** main/daily databases (auto-imported from a ClamAV install or downloaded), your own JSON definitions | MalwareBazaar recent + your definitions + malware package/certificate blocklists | ClamAV's byte-pattern (.ndb) signatures and vendor-exclusive research aren't included |
| 2 | **Cloud reputation** | VirusTotal (70+ engines) for unknown programs (automatic in Process Guard), file upload, link reputation | VirusTotal for newly installed sideloaded apps | Free VirusTotal key = 4 lookups/min, 500/day |
| 3 | **Blocking before infection** | **Process Guard**: new processes are detected within ~250 ms, unknown unsigned programs are frozen, scanned, then killed + quarantined or resumed. Authenticode signature checks | Every new/updated app is scanned the moment it installs; malicious downloads are quarantined immediately | True pre-execution blocking needs a Microsoft-signed kernel driver |
| 4 | **Behaviour / ransomware** | **Ransomware Shield**: bait files, mass-encryption detection (entropy), finds the guilty process (Restart Manager) and freezes it, **backup vault + one-click rollback** | Early warning on mass file changes, listing recently installed apps | No kernel-level behaviour engine or memory scanning |
| 5 | **Deep analysis / emulation** | Scans inside ZIP/JAR/APK/Office files (recursive) and 7z/RAR/ISO (with 7-Zip). Office **macro extraction** (MS-OVBA), base64 **PowerShell deobfuscation**, **PE import analysis** (injection, hollowing, keyloggers, credential theft), encrypted-archive tricks. Dynamic analysis in **Windows Sandbox** | APK **DEX code analysis** (SMS fraud, device locking, accessibility abuse, root, hidden code, spyware), nested archives | No CPU emulator/unpacker |
| 6 | **Web & email** | Web Shield (hosts blocklist: malware/phishing/adult) + **Protected DNS** (Cloudflare/Quad9, DNS-over-HTTPS on Win 11), link checker, `.eml`/mbox scanning, Outlook attachment cache + Thunderbird mailboxes | **Web Shield VPN**: local DNS filter for every app, encrypted DNS-over-HTTPS, share-to-check links | No HTTPS traffic inspection |
| 7 | **Extras** | Firewall (on/off, stealth mode, block any program, live connections), **password manager** (DPAPI + master password), password & email breach checks, parental controls (adult blocking, family DNS, PIN) | **App firewall** (block internet per app), password manager (AES-256-GCM), breach checks, parental controls, **anti-theft** by SMS (locate, lock, alarm, wipe) + failed-unlock alerts | **VPN**: a privacy VPN needs servers (see below) |
| 8 | **Self-protection & signing** | Watchdog restarts AegisGuard if killed, process can't be terminated by non-admin programs, elevated logon task, locked data folder, settings PIN, integrity check, **code signing in the build** | Device-admin uninstall protection, tamper SMS alert, PIN lock, **release-key signing in the build** | Lab certification is something you apply for (see below) |

Plus everything from 1.0: real-time file protection, quick/full/custom scans, quarantine, startup-item audit, hosts-file hijack check, Defender second opinion, scheduled scans, CLI.

## Build (no Android Studio needed)

1. Upload the **contents** of this folder to a GitHub repository named `AegisGuard` (keep `.github`).
2. Open **Actions**. The build takes about 8 minutes. Download **AegisGuard-Windows** (`AegisGuard-Setup.exe`, `AegisGuard.exe`, `aegis-cli.exe`) and **AegisGuard-Android** (`AegisGuard.apk`).
3. Tag a release `v2.0.0` to publish the files automatically.

## First-time setup

**Windows**
1. Install with `AegisGuard-Setup.exe` and keep *"Start real-time protection when Windows starts"* ticked. This creates an elevated logon task, so every shield runs with full rights.
2. Open **Updates → Update now**. This downloads the MalwareBazaar feeds, the Web Shield lists and the ClamAV daily database.
   - For the full ClamAV database: install ClamAV for Windows, let `freshclam` download, then **Tools → Import ClamAV database** (it is detected automatically).
3. **Settings → Cloud & identity**: paste a free VirusTotal API key from virustotal.com → profile → *API key*.
4. **Protection**: choose the Web Shield categories and optionally *Protected DNS*.
5. **Settings → Self-protection**: set a PIN and click *Lock AegisGuard data folder*.

**Android**
1. Install `AegisGuard.apk`. Then tap **Grant file access** and allow notifications.
2. Turn on **Web Shield** and accept the VPN prompt. In Android Settings → Network → *Private DNS*, choose **Off** or **Automatic**.
3. Tap **Update**.
4. **Settings**: add your VirusTotal key and set a PIN.
5. **Device protection**: enables uninstall protection and remote lock/wipe.
6. **Anti-theft**: enable it, add a trusted number, and allow SMS + location ("Allow all the time").
   From any phone, text: `AEGIS <PIN> LOCATE` / `LOCK` / `ALARM` / `WIPE`.

## Code signing (removes "Unknown publisher" warnings)

Add these **GitHub → Settings → Secrets and variables → Actions** secrets. The build signs automatically when they exist:

| Secret | What |
|---|---|
| `WINDOWS_PFX_BASE64` | Your code-signing certificate (.pfx) as base64 (`[Convert]::ToBase64String([IO.File]::ReadAllBytes("cert.pfx"))`) |
| `WINDOWS_PFX_PASSWORD` | Its password |
| `ANDROID_KEYSTORE_BASE64` | Your release keystore (.jks) as base64 |
| `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD` | Keystore details |

Create an Android keystore with: `keytool -genkey -v -keystore release.jks -keyalg RSA -keysize 2048 -validity 10000 -alias aegis`.
Windows certificates come from a certificate authority (Certum, SSL.com, DigiCert…). An EV certificate builds SmartScreen reputation fastest.

## Certification & reputation (steps only you can take)

- **Microsoft**: submit your signed EXE at microsoft.com/wdsi/filesubmission ("software developer") so Defender and SmartScreen trust it.
- **VirusTotal**: check that other engines don't flag AegisGuard. Report false positives to those vendors.
- **AV-TEST / AV-Comparatives / SE Labs**: these labs certify products on request (usually paid, and they need a cloud-backed detection engine). Apply on their websites once detection is strong.
- **Google Play**: SMS, background-location, VPN, device-admin and all-files permissions need policy declarations. The APK is built for direct installation.

## About a VPN

A privacy VPN (hiding your IP address) needs servers in other countries, which cost money to run. AegisGuard's Android Web Shield already encrypts your DNS lookups (DNS-over-HTTPS). For a full VPN, use a reputable service (e.g., Proton VPN's free tier) or self-host WireGuard. Only one VPN can be active on Android at a time, so turn off Web Shield while it's on.

## Testing safely

- **EICAR test file** (eicar.org): detected everywhere, including inside ZIPs and email attachments.
- **Web Shield / link checker**: add a test domain to the custom list (`definitions/domains/custom.txt` on Windows) or try the AMTSO feature-check pages (amtso.org/security-features-check).
- **Ransomware Shield**: open one of the hidden `!AegisGuard_bait…` files in Documents and edit it. The shield triggers, and *Restore my files* rolls changes back.

## Layout

```
definitions/signatures.json        shared definitions
windows/aegis/
  engine.py      scan pipeline (signatures → patterns → rules → deep → heuristics)
  hashdb.py      million-entry signature database + ClamAV import
  deep.py        archives, macros, PowerShell, PE imports, email, Windows Sandbox
  cloud.py       VirusTotal, Pwned Passwords, HIBP
  processguard.py, ransomware.py, realtime.py, webshield.py, firewall.py, vault.py, selfprotect.py, winapi.py
  gui.py, gui_extra.py               interface
android/app/src/main/java/com/aegisguard/antivirus/
  Engine.kt (scanners + DEX analysis), ShieldVpnService.kt (Web Shield + app firewall), AntiTheft.kt (SMS commands + device admin),
  Vault.kt, Cloud.kt, Blocklists.kt, Tools.kt, ProtectionService.kt, MainActivity.kt, Store.kt, Updater.kt
```
