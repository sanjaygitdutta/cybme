# Cybme — India-First Mobile Cyber Shield (Android)

**Cybme** is a privacy-first, Google Play store-safe Android cybersecurity application built in native **Kotlin + Jetpack Compose (Material 3)** designed to defend everyday Indian smartphone users and families against the **7 core consumer cyber threats**.

## Protected Threat Vectors

1. **Social Engineering & Impersonation ("Digital Arrest")**
   - Native Android `CallScreeningService` (`ROLE_CALL_SCREENING`, Android 10+) with canonical Indian `+91`/10-digit blocklist matching
   - TRAI `1600`/`1601` BFSI & `140` telemarketer classifier + high-risk foreign VoIP scam prefix warnings (`+855`, `+95`, `+856`, `+92`, etc.)
   - 30-second interactive **Digital Arrest Reality Check**, 25+ **Verified Official Indian Helplines**, **Family Guardian + AI Voice-Cloning Verbal Safe-Word**, and **1930 / `##002#` Golden-Hour Emergency Kit**
2. **Phishing & Smishing (SMS / Links / WhatsApp)**
   - Multi-layer URL analyzer (50+ Indian brand spoofing rules, Punycode/IDN homographs, `@` authority tricks, direct `.apk` traps, safe HTTPS redirect unshortener, live RDAP domain-age checks, and synced OpenPhish + URLhaus Mirror + Phishing.Database Room cache)
   - TRAI DLT SMS header verifier (`-T`, `-S`, `-G`, `-P` vs. 10-digit personal bank spoofs)
   - Multilingual scam analysis (**English, Hinglish, Hindi, Marathi, Tamil, Telugu, Bengali, Kannada**) with bundled **Devanagari + Latin ML Kit OCR** and Android Share Sheet integration
3. **Malicious QR Codes ("Quishing") & UPI Fraud**
   - Live CameraX + ML Kit QR scanner & WhatsApp gallery QR import
   - Pre-flight UPI URI decoder (`upi://pay`, `upi://mandate` AutoPay traps, `upi://collect`), tampered-sticker payee verification, direct `.apk` & `*401*`/`*21*` call-forwarding QR blocker
4. **Malware, Banking Trojans, RATs & Malicious APKs**
   - Store-safe **On-Demand `.apk` File Pre-Inspector** (Storage Access Framework + `PackageManager.getPackageArchiveInfo()` inspecting `<uses-permission>`, `<service>`, and `<receiver>` capabilities + Coalition Against Stalkerware indicator catalog)
   - Play-compliant `<queries>` detection for installed screen-sharing/remote-access apps (AnyDesk, TeamViewer, RustDesk, AirDroid, Zoho Assist) and live Call + Virtual Display **Kill-Chain Guard**
5. **Credential Theft & Data Breaches**
   - Zero-knowledge **HIBP Pwned Passwords k-Anonymity** checker + secure password generator
   - **XposedOrNot** email breach monitor + local Room watchlist + persistent **7-Point Account, Phone & SIM Hardening Checklist**
6. **Network & Wi-Fi Attacks (MitM)**
   - Real-time Wi-Fi encryption status, Captive Portal & HTTP Proxy MitM detection, Private DNS (DoT) audit, live HTTPS TLS certificate handshake probe, and 1-tap Quad9 / Cloudflare Malware-Blocking DNS setup
7. **Investment, Job & Predatory Loan Frauds**
   - Dedicated detector for Telegram/YouTube part-time task scams, fake VIP trading/crypto groups, and predatory 7-day extortion loan apps (including APK Contacts + Gallery + Call-Log blackmail signatures) with direct **SEBI**, **RBI Forex Alert List**, and **RBI Sachet** verification links

## Privacy & Store Safety (DPDP Compliant)
- **Zero restricted permissions:** Does not request `QUERY_ALL_PACKAGES`, `READ_SMS`, `RECEIVE_SMS`, `READ_CALL_LOG`, `READ_CONTACTS`, `BIND_ACCESSIBILITY_SERVICE`, or `MANAGE_EXTERNAL_STORAGE`.
- **On-device first:** QR/UPI parsing, OCR, TRAI checks, PII redaction, and scan history stay strictly local, with 1-tap full local data erasure.

## Building & Testing

```powershell
# Run all 43 unit tests across all 7 threat engines
.\gradlew.bat testDebugUnitTest

# Build Debug APK
.\gradlew.bat assembleDebug

# Build Signed Release APK & Play Store AAB (requires local keystore.properties)
.\gradlew.bat assembleRelease bundleRelease
```

### Release Signing Setup
Create a gitignored `keystore.properties` in the project root:
```properties
storeFile=cybme-release.jks
storePassword=YOUR_STORE_PASSWORD
keyAlias=cybme-release
keyPassword=YOUR_KEY_PASSWORD
```
