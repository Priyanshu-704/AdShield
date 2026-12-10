# AdShield Mobile (Android Local VPN Ad Blocker)

**AdShield Mobile** is a standalone native Android application—completely separate from the Chrome extension—that uses Android's `VpnService` API to create an **on-device local DNS sinkhole** (no root required, no remote VPN server).

## How It Works
1. **Local DNS-Only TUN Routing**: Creates a virtual interface (`10.88.0.1/32`) with a local virtual DNS server (`10.88.0.2`). Only DNS queries (UDP port 53) are routed through the app; all normal video/game/web TCP & UDP traffic goes directly over your Wi-Fi/mobile network with minimal battery impact.
2. **Instant On-Device Sinkhole**: Every DNS lookup across installed apps is checked against `assets/blocklist.txt` plus your custom rules (`DomainBlocklist`). Matching ad/tracker domains immediately receive a local `0.0.0.0`/`::` or `NXDOMAIN` reply.
3. **Upstream Forwarding**: Allowed domains are forwarded over a `VpnService.protect()`-ed UDP socket to your chosen DNS resolver (`1.1.1.1`, `9.9.9.9`, `8.8.8.8`, or `94.140.14.14`).
4. **App Bypass**: Any app (such as banking/UPI apps) can be excluded via `AppBypassActivity` (`VpnService.Builder.addDisallowedApplication`).

## Platform Scope & Limitations
- **Works best for**: Banner ads, third-party in-app ad SDKs (AdMob, Unity Ads, AppLovin, IronSource, Vungle, etc.), analytics trackers, and web/in-app browser ad networks across Android apps without root.
- **Limitation**: Apps that serve **first-party encrypted ads from the same domain as core media** (such as the native YouTube, Instagram, or Facebook Android apps) cannot be 100% ad-blocked at the DNS layer without breaking media playback. For YouTube on mobile, use an extension-capable browser on `m.youtube.com` with the browser extension.

## Project Structure
```text
AdShield-Mobile/
├── settings.gradle.kts
├── build.gradle.kts
├── gradle.properties
└── app/
    ├── build.gradle.kts
    ├── proguard-rules.pro
    └── src/
        ├── main/
        │   ├── AndroidManifest.xml
        │   ├── assets/blocklist.txt
        │   ├── java/com/adshield/mobile/
        │   │   ├── core/          # Pure Java IP/UDP + DNS + blocklist engine
        │   │   ├── data/          # SharedPreferences & live stats repository
        │   │   ├── vpn/           # AdShieldVpnService & BootReceiver
        │   │   └── ui/            # MainActivity, RulesActivity, AppBypassActivity
        │   └── res/               # Dark theme XML layouts, drawables, strings
        └── test/java/com/adshield/mobile/core/
            └── CoreEngineTest.java
```

## Building the APK
Prebuilt debug APK (for direct installation on Android) is available at [`apk/app-debug.apk`](apk/app-debug.apk).

To build from source, open the `AdShield-Mobile/` folder in **Android Studio** (with Android SDK Platform 34 installed), or build from command line once `ANDROID_HOME` / `local.properties` points to your Android SDK:

```bash
cd AdShield-Mobile
gradle assembleDebug
```

The debug APK will be generated at `app/build/outputs/apk/debug/app-debug.apk`.
