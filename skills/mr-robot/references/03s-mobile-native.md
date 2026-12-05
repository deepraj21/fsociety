# 03s — Mobile & native bridges (CWE-926/919/200/295 · WSTG-CLNT · A01/A04:2025)

Deep links, WebViews, and local IPC are the mobile attack surface that REST
catalogs miss. **Load when** Phase 1 finds `android/`, `ios/`, `*.xcodeproj`,
`*.gradle`, React Native / Flutter / Capacitor / Cordova, App Link /
Universal Link manifests, or `WKWebView` / `WebView` bridge code.

**Prove discipline:** static/manifest/source by default. Optional `adb` /
simulator steps only if the user confirms a **local emulator or device they
own** (Phase 0). Never third-party App Store binaries, never other people's
devices, no Appium/Frida required.

## 0. Inventory (Phase 1 feed)

- **Detect (trees):** `android/`, `ios/`, `macos/`, `*.xcodeproj`,
  `AndroidManifest.xml`, `Info.plist`, `pubspec.yaml` (Flutter),
  `capacitor.config.*`, `config.xml` (Cordova), `react-native` / `expo` deps.
- **Detect (bridges):** `addJavascriptInterface`, `WKScriptMessageHandler`,
  `javascriptInterfaces`, `FlutterJavascriptChannel`, `cordova.exec`,
  `@capacitor` plugins with native permission.
- **Detect (links):** `intent-filter` + `android:autoVerify`,
  `apple-app-site-association`, custom URL schemes (`myapp://`),
  `CFBundleURLTypes`, Android App Links JSON.
- **Output:** entry points = exported components + schemes + bridge methods —
  those are the §1–6 targets.

## 1. Deep links & intent hijack (CWE-926/940)

- **Detect:** custom schemes without path allowlists; App Links /
  Universal Links with `autoVerify` false or missing AASA / assetlinks;
  exported Activities/Views that accept `intent://` data into auth or payment
  flows; iOS `openURL` handlers that trust query params for session tokens.
- **Verify:** can a foreign app/page trigger the handler with attacker
  query/path? Does the handler grant state **before** auth?
- **Prove (source or local emulator):** quote the intent-filter / URL type +
  the handler that reads `getData()` / `url.query`. On a user-owned emulator
  only: one `adb shell am start -a android.intent.action.VIEW -d '…'` with a
  marker path — must not auto-login. Tag `mobile-bridge` / `authz-bypass`.
- **Impact:** phishing → token steal, or silent state change via link.

## 2. WebView bridge & navigation (CWE-919/79)

- **Detect:** `setJavaScriptEnabled(true)` + file:// or universal browsing;
  `addJavascriptInterface` on API < boundary without `@JavascriptInterface`
  care; `WKWebView` script handlers that expose filesystem/keystore;
  missing navigation allowlist (`shouldOverrideUrlLoading` /
  `decidePolicyFor`); `loadUrl` with user-controlled strings.
- **Verify:** bridge method reachable from page content the attacker can
  influence (deep link → WebView, or XSS in loaded origin — chain 03a).
- **Prove:** source trace page → bridge → sink (file read, intent send,
  token return). Marker method name in the report. No drive-by on real
  devices you don't own.
- **Impact:** native RCE-adjacent or token exfil → `mobile-bridge` + often
  `rce-chain` / `credential-exposure`.

## 3. Local storage secrets (CWE-312/922)

- **Detect:** tokens/refresh in `SharedPreferences` / `UserDefaults` /
  `AsyncStorage` / `SecureStorage` misused as plaintext; logging of auth
  headers; backup-enabled Android apps (`allowBackup=true`) holding secrets;
  Flutter `shared_preferences` for session.
- **Verify:** secret is long-lived (refresh/session) and readable without
  biometric/keystore gate.
- **Prove:** file:line of write + read path; on emulator (user-owned) one
  `adb backup` / defaults read showing the marker token class — redact the
  value in the report.
- **Impact:** device backup / malware read → account takeover.

## 4. Cleartext & pinning posture (CWE-295/319)

- **Detect:** `android:usesCleartextTraffic="true"`,
  `NSAllowsArbitraryLoads`, debug-only pinning disabled left on in release
  (`BuildConfig.DEBUG` inverted wrong); custom `TrustManager` that accepts
  all; OkHttp `CertificatePinner` empty in prod flavor.
- **Verify:** release/prod flavor actually ships the weak config (gradle
  productFlavors / xcconfig).
- **Prove:** quote manifest/Info.plist/network-security-config for the
  **release** variant. MitM of third-party traffic is out of scope (03l
  loopback-only rule still applies) — this row is **config posture**, not a
  live strip.
- **Impact:** credential/session exposure on hostile networks → medium/high.

## 5. Exported components & debug (CWE-926/489)

- **Detect:** `android:exported="true"` on Activities/Services/Providers/
  Receivers that touch auth or data; `android:debuggable="true"` in release
  merge; ContentProviders without path-permission; iOS debug entitlements
  in App Store build configs.
- **Verify:** exported entry accepts untrusted intents and reaches a
  privileged sink.
- **Prove:** manifest quote + code path; optional one emulator intent to a
  marker. Tag `mobile-bridge` / `authz-bypass`.
- **Impact:** any local app → privileged action.

## 6. Local IPC / debug ports (cross-link 08)

- **Detect:** React Native / Metro / Flutter DevTools ports in release;
  custom localhost HTTP servers inside the app; App Groups / Keychain access
  groups too broad; Desktop Electron `nodeIntegration` / `contextIsolation`
  gaps when the "native" shell is Electron.
- **Verify:** release build still opens the debug port, or IPC has no origin
  check (pairs with [08-local-daemons.md](08-local-daemons.md)).
- **Prove:** source/config; `daemon-sweep.sh` only if a loopback listener is
  local and user-confirmed.
- **Impact:** drive-by from a browser Origin → native bridge.

## Probe discipline

- Source/manifest first; emulator/device only with explicit user ownership
  confirmation in-thread.
- ≤5 adb/simulator actions; marker deep-link values (`mr-robot-poc`); never
  install malware, never attack other apps on the device.
- No Frida/objection required — if used, same ownership gate; record as
  coverage when skipped.
- Cleartext/pinning = config findings; do not run LAN MITM (Phase 0).

## Chaining ideas (Phase 4/5)

Deep link (§1) → WebView (§2) → bridge token read → account takeover ·
`allowBackup` (§3) + no device encryption story → offline token theft ·
exported provider (§5) + desktop daemon (08) → same Origin-hijack class ·
cleartext (§4) + 03l HAR on a local proxy the user owns → session in transit.

## References

- Android: Intent filters, App Links, Network Security Config, WebView
  `@JavascriptInterface` rules
- Apple: Universal Links (AASA), App Transport Security, WKWebView message
  handlers
- OWASP MASVS / WSTG client-side
- Related: [03a](03a-injection.md) XSS into WebView · [03b](03b-auth-gateway.md)
  token handling · [08-local-daemons.md](08-local-daemons.md) loopback ·
  [03l](03l-traffic-interception.md) capture-first ·
  [06-remediation.md](06-remediation.md) § Mobile
