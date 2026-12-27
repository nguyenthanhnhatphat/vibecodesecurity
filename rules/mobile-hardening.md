# Mobile App Hardening & Anti-Crack / Anti-Bypass Checklist (APK / IPA)

Load this rule pack whenever the target is an Android `.apk`, iOS `.ipa`, Flutter, React Native, Kotlin/Java, or Swift/Obj-C repository.

## Defense-in-Depth Principle (Never Trust the Client Alone)
Any check running strictly inside the APK/IPA can eventually be patched with Frida, objection, apktool, or Hopper. **Every security decision that protects money, licenses, premium assets, or tenant data MUST be verified server-side.** Client-side defenses raise the cost of cracking and block automated script-kiddies.

---

## Layer 1 — Packaging, Obfuscation & Binary Hardening
- [ ] **Android R8 / ProGuard:** `isMinifyEnabled = true` (`minifyEnabled true`) and `isShrinkResources = true` in `release` buildType.
- [ ] **Flutter release flags:** build with `--obfuscate --split-debug-info=build/symbols` (never commit/bundle symbols inside the APK/IPA).
- [ ] **React Native:** compile JS to **Hermes bytecode** and **exclude all `.js.map` / `.map` source maps** from release bundles.
- [ ] **Release flags off:** `android:debuggable="false"`, `android:testOnly="false"`, `android:usesCleartextTraffic="false"`, `android:allowBackup="false"`.
- [ ] **iOS ATS & sandbox:** remove `NSAllowsArbitraryLoads=true`, keep `UIFileSharingEnabled=false` and `LSSupportsOpeningDocumentsInPlace=false` unless explicitly required.
- [ ] **Signing:** release APK must be signed with a production keystore (APK Signature Scheme v2/v3), never a debug keystore or unsigned archive.

## Layer 2 — Asset Protection (Chống đục asset & trích xuất dữ liệu)
- [ ] **No secrets inside the binary:** never ship `.env`, private keys (`.pem`, `.key`, `.p12`, `.jks`, `.keystore`), admin/service-role keys, or hardcoded API secrets in `assets/`, `res/raw/`, or JS bundles.
- [ ] **Protect paid/sensitive assets:** deliver premium content, ML models, pricing rules, and license data over authenticated server APIs with short-lived signed URLs rather than bundling raw files in `assets/`.
- [ ] **Encrypt local caches & DBs:** store tokens/keys in **iOS Keychain**, **Android Keystore / EncryptedSharedPreferences**, or **FlutterSecureStorage** — never `SharedPreferences`, `AsyncStorage`, or plain `UserDefaults`. Use SQLCipher for sensitive offline SQLite databases.
- [ ] **Integrity check critical bundled assets:** verify SHA-256 / HMAC signatures (or download encrypted blobs keyed by server-issued session keys) before loading critical configs or templates.

## Layer 3 — Anti-Bypass, Anti-Tampering & Runtime Protection
- [ ] **TLS Certificate Pinning (no bypasses):** pin your API domain certificates or SPKI hashes (with a backup pin for rotation). Reject empty `TrustManager`, `ALLOW_ALL_HOSTNAME_VERIFIER`, and `badCertificateCallback = (...) => true` in production!
- [ ] **App Attestation (server-verified):**
  - Android: **Play Integrity API** (verify nonce & verdict on backend).
  - iOS: **App Attest / DeviceCheck** (verify attestation on backend).
- [ ] **Tamper & hooking resistance (layered, not sole gate):** detect repackaged app signature hash, debugger attachment (`ptrace` / `Debug.isDebuggerConnected()`), root/jailbreak artifacts, and Frida default ports/libraries — fail gracefully or restrict sensitive actions **and** report telemetry to backend.
- [ ] **No client-side bypass flags:** eliminate hardcoded `isPremium = true`, `isPro = true`, `bypassLicense = true`, `skipRootCheck = true`, or `disableSslPinning = true` in release builds.

## Layer 4 — Components, Deep Links & WebView Hardening
- [ ] **Exported components:** set `android:exported="false"` on internal `activity`, `service`, `receiver`, and `provider` declarations; require signature/custom permissions where external access is intended.
- [ ] **App Links / Universal Links:** prefer verified HTTPS App Links / Universal Links over custom `CFBundleURLSchemes` to prevent scheme hijacking.
- [ ] **WebView:** disable `addJavascriptInterface` and `allowFileAccessFromFileURLs` unless strictly necessary; strictly allowlist navigated origins.

---

## Defending Against Reverse-Engineering Tools (Threat Model)

| Tool / Class | What Attackers Use It For | What Developers Must Harden |
|---|---|---|
| **jadx / androguard** | Decompile DEX → readable Java/Kotlin, inspect strings, call graphs, API endpoints | Enable R8/ProGuard (`isMinifyEnabled = true`), remove secrets from `strings.xml`/constants, move sensitive logic & keys to backend |
| **Apktool / APKLab** | Decode `AndroidManifest.xml`, `res/xml/`, smali; patch & re-sign APK | Remove `<certificates src="user" />` from release `network_security_config.xml`, set `exported="false"`, verify APK signing cert hash on server via Play Integrity |
| **Frida** | Hook Java/Obj-C/native functions at runtime to bypass SSL pinning, root/jailbreak, or license checks | Never rely solely on client-side checks; verify **Play Integrity** / **App Attest** + entitlements **server-side**; layer anti-hook/anti-debug checks as friction |
| **Ghidra** | Reverse-engineer native `.so` / Mach-O / ELF binaries | Strip debug symbols (`*.dSYM`, `*.sym`, `*.pdb`, `*.dbg`), compile with release flags, never store master keys or hardcoded license algorithms in native code |
| **MobSF** | Automated static + dynamic mobile audit (same checks attackers run first) | Run `vibecodesecurity scan app-release.apk` / `MyApp.ipa` in CI before release to fix every flag MobSF would raise |

## Why Open-Source Hardening Still Stays Safe (Kerckhoffs's Principle)
Do **not** rely on hiding `vibecodesecurity` itself. Security holds even when an attacker reads this repository line by line because:
1. **Per-project private rules:** store internal/proprietary detection rules in `.vibecodesecurity/private-rules.json` (gitignored, or injected via CI secrets) — never in the public scanner repo.
2. **Unique per-app secrets:** SPKI pin hashes, HMAC asset keys, attestation nonces, and signing cert digests are unique per deployed app and live in the developer's private environment.
3. **Server-side authority:** real authorization, pricing, licensing, and integrity decisions execute on the developer's private backend — attackers cannot see or patch them from the APK/IPA.

---

## Quick Verification Remediation Examples

### Flutter — Never bypass TLS
```dart
// BAD: allows MITM / Burp / Frida cracking
client.badCertificateCallback = (cert, host, port) => true;
// GOOD: remove badCertificateCallback and pin SPKI/certificate via SecurityContext
```

### Android Gradle — Enable R8 obfuscation in release
```kotlin
buildTypes {
    release {
        isMinifyEnabled = true
        isShrinkResources = true
        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
    }
}
```
