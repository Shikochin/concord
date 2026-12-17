## Tunables

| Item | Value | Basis | Citation or derivation |
|---|---|---|---|
| `android::abi::PACKAGE_CAPACITY` | 223 | C | Android installs a package only if its manifest name passes validateName, which allows ASCII letters, digits, `_` and `.` up to MAX_FILE_NAME_SIZE = 223 characters (Android 36 sources `android/content/pm/parsing/FrameworkParsingPackageUtils.java:58`, `:98-99`, called from `ApkLiteParseUtils.java:916-917`), so 223 bytes hold any name the host returns; the grow-and-retry path stays for anything else. |
| `ffi::remote::TIMEOUT` | 3 s | B | Analogue for a stalled worker control exchange waiting for a descriptor or its acknowledgement (`crates/ffi/src/remote.rs:143-151,215-219`). The mihomo stream-open watchdog allows 3 s for a peer response (`transport/anytls/session/session.go:148`). The local socket applies that interval separately to reads and writes. |
