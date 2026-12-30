# CloudSync

This library provides serverless, end-to-end encrypted (at rest) multi-device data synchronization using a user's existing third-party cloud storage account as the shared transport.  
No custom backend server, discovery service, or manual device pairing (such as QR codes) is required.

Updates are stored as a linear, versioned history of immutable encrypted files using forward-only streaming I/O, keeping memory usage low even for large payloads. All time based checks rely strictly on server-assigned file timestamps rather than local device clocks.

---

## Modules & Installation

CloudSync is published as three Maven artifacts under `com.seblit.cloudsync` (plus the parent POM required for resolution):

| Artifact | Purpose |
|---|---|
| `cloudsync-core` | Interfaces, `SyncConfig`, streaming envelope framing, and `SyncService` |
| `cloudsync-crypto-tink` | Default `CryptoProvider` backed by Google Tink (depends on `cloudsync-core`) |
| `cloudsync-gdrive` | Google Drive REST API v3 `CloudService` using Ktor Client (depends on `cloudsync-core`) |

### Gradle (Kotlin DSL)

```kotlin
repositories {
    maven {
        url = uri("https://maven.pkg.github.com/SebLit/CloudSync")
        credentials {
            username = project.findProperty("gpr.user") as String? ?: System.getenv("GITHUB_ACTOR")
            password = project.findProperty("gpr.key") as String? ?: System.getenv("GITHUB_TOKEN")
        }
    }
}

dependencies {
    implementation("com.seblit.cloudsync:cloudsync-crypto-tink:1.0.0")
    implementation("com.seblit.cloudsync:cloudsync-gdrive:1.0.0")
}
```

Both `cloudsync-crypto-tink` and `cloudsync-gdrive` pull `cloudsync-core` transitively.

> **Android / Tink hint:** `cloudsync-crypto-tink` depends on the JVM artifact `com.google.crypto.tink:tink`. If your Android app already includes `com.google.crypto.tink:tink-android`, exclude `tink` to avoid duplicate classes on the classpath:
>
> ```kotlin
> implementation("com.google.crypto.tink:tink-android:1.24.0")
> implementation("com.seblit.cloudsync:cloudsync-crypto-tink:1.0.0") {
>     exclude(group = "com.google.crypto.tink", module = "tink")
> }
> ```

---

## API Implementation

### `CloudService<F : CloudFile>`

Provider-agnostic abstraction over cloud storage. Each implementation chooses its own base directory and manages the three CloudSync subfolders (`devices`, `updates`, `init`) underneath it.

- `CloudFile` exposes only `name`; implementations encapsulate provider-native identifiers and **must** implement `equals` and `hashCode` based on stable file identity so duplicate filenames can be distinguished.
- `CloudFileMetadata` exposes server-assigned `createdAtMillis` and `modifiedAtMillis`.
- Required operations: `search`, `getMetaData`, `read`, `create`, `update`, and `delete`.

### `SecureStorage`

Pure read/write persistence for the device ID and asymmetric key pairs (`KeyPairBytes`). Implementations must **not** interpret sync state—missing values simply return `null`.

- `readDeviceId()` / `writeDeviceId(deviceId)`
- `readEncryptionKeyPair()` / `writeEncryptionKeyPair(keyPair)`
- `readSigningKeyPair()` / `writeSigningKeyPair(keyPair)`

### `CryptoProvider`

Provides asymmetric key generation/validation, CSPRNG random bytes (`nextSecureBytes`), symmetric key wrapping/unwrapping, streaming signing/verification (`StreamingSigner`, `StreamingVerifier`), and self-delimiting chunked streaming AEAD wrappers (`wrapEncryptingSink`, `wrapDecryptingSource`).

- **Exception contract:** Implementations must report cryptographic, framing, and key-integrity failures by throwing `CryptoIntegrityException` so `SyncService` can distinguish them from `SyncProcessor` errors.
- Closing the encrypting `Sink` or decrypting `Source` must **not** close the underlying stream (allowing the trailing signature to be written/read).

### `SyncProcessor<T>`

Application-supplied payload processor. Incoming payloads are always passed as streaming `Source` instances so the application controls memory usage.

- `processUpdate(data: Source)` — Streams and stages an incoming incremental update. May throw if the payload cannot be processed.
- `processSnapshot(data: Source): T?` — Streams and stages a full initialization snapshot. Returns optional data to merge and push after initialization completes, or `null` otherwise (i.e. offline-accumulated data from before the sync).
- `exportSnapshot(sink: Sink)` — Streams the app's current full state when onboarding another device.
- `resolveConflicts(incoming: Source, pending: T): T?` — Called once per incoming update encountered during a push. Stages `incoming`, resolves content conflicts against `pending`, and returns the updated `T` to continue pushing—or `null` if the outgoing push has become obsolete.
- `commitChanges(success: Boolean)` — Two-phase completion callback invoked per confirmed or aborted update:
  - `true` once cloud state was successfully updated.
  - `false` if signature verification, processing, or cloud finalization failed so staged changes can be rolled back.
  - Not called between a lost push attempt and its subsequent `resolveConflicts` call.

### `SyncDataSerializer<T>`

Functional interface writing outgoing data `T` into an encrypting `Sink`:

```kotlin
fun interface SyncDataSerializer<T> {
    fun write(data: T, sink: Sink)
}
```

### `SyncConfig`

| Parameter | Default | Description |
|---|---|---|
| `settleWindow` | `5.seconds` | Minimum server-measured age before newly created update and snapshot files are consumed |
| `inactiveThreshold` | `30.days` | Age after which a device's server `modifiedAt` is treated as inactive and excluded from GC |

---

## Default Implementations

### `TinkCryptoProvider` (`cloudsync-crypto-tink`)

Default `CryptoProvider` backed by Google Tink subtle primitives using raw, interoperable byte formats (no Tink protobuf wire wrappers):

- **Key wrapping:** Ephemeral X25519 ECDH + HKDF-SHA256 + AES-256-GCM
- **Streaming encryption:** `AesGcmHkdfStreaming` (AES-256-GCM-HKDF, default 64 KiB segments) inside self-delimiting length-prefixed frames terminated by a zero-length sentinel
- **Streaming signatures:** Domain-separated SHA-256 digest signed with Ed25519
- Validates frame length headers against Tink's exact `maxOf(headerLength, ciphertextSegmentSize)` bound and wraps Tink/framing errors in `CryptoIntegrityException`.

### `GoogleDriveCloudService` (`cloudsync-gdrive`)

Default `CloudService<GoogleDriveFile>` targeting Google Drive REST API v3 using Ktor Client (`CIO`):

- Stores files under `appDataFolder/<baseDirectoryName>/` (`drive.appdata` scope). Use a unique `baseDirectoryName` (such as your app's package name) so multiple apps sharing the same Google account never collide.
- Uses Drive's internal `fileId` for `GoogleDriveFile` equality to handle duplicate filenames safely.
- Caches metadata returned by `files.list` so `getMetaData` avoids extra HTTP calls.
- Invalidates cached folder IDs and retries once on HTTP `404`.
- **Threading note:** Because Ktor's streaming channel adapters bridge synchronous `kotlinx.io` calls via `runBlocking`, invoke methods on a background/IO dispatcher rather than a UI main thread.

---

## `SyncService`

`SyncService<F : CloudFile, T>` is the library's main entry point. It is strictly single-threaded (calls are `suspend` solely to support non-blocking `CloudService` implementations); callers choose the thread/dispatcher and must not invoke methods concurrently on the same instance.

```kotlin
val syncService = SyncService(
    cloud = GoogleDriveCloudService(
        baseDirectoryName = "com.example.myapp",
        accessTokenProvider = { fetchOAuthToken() },
    ),
    crypto = TinkCryptoProvider(),
    storage = mySecureStorage,
    processor = mySyncProcessor,
    serializer = SyncDataSerializer { data, sink -> writeMyData(data, sink) },
    config = SyncConfig(),
)
```

### Functions

#### `suspend fun sync(): SyncResult`
Runs a full synchronization cycle:
1. Registers the device if no matching registry entry exists (requires `INITIALIZATION` if other devices are already registered)
2. Refreshes the device's registry entry to obtain the current server timestamp and recovers corrupted/missing keys if needed.
3. If in `INITIALIZATION`, looks for settled snapshots targeting this device, applies the newest valid snapshot, deletes all snapshots for this device, commits, and merges/pushes any pending outgoing updates.
4. If `SYNCED`, checks for missing version gaps then sequentially pulls and commits settled updates, and provides encrypted snapshots for other devices waiting in `INITIALIZATION`. Goes back to `INITIALIZATION` if device can't be brought up-to-date due to missing update files.

Returns:
- `SyncResult.UpToDate` — Caught up (also returned after completing initialization).
- `SyncResult.Updated` — One or more updates were applied and committed.
- `SyncResult.WaitingForInitialization` — Waiting for another synced device to provide a snapshot.
- `SyncResult.UpdateFailed(cause)` — Processing or cloud finalization failed without resetting the device to initialization.

#### `suspend fun push(data: T): PushResult`
Publishes `data` as the next incremental update:
- If unregistered, registers first (throws `NotInitializedException` if other devices already exist).
- Catches up on pending updates via `SyncProcessor.resolveConflicts` before uploading.
- Encrypts the payload for **all** registered devices (including those in `INITIALIZATION`) and checks for conflicts both before and after uploading.
- If another device provided an update simultaneously but finished faster, resolves conflicts against the new pending update, and pushes its update afterward (unless obsoleted through the updates)

Returns:
- `PushResult.PUSHED` — Uploaded cleanly with no conflicts.
- `PushResult.PUSHED_AFTER_CONFLICTS` — Uploaded after resolving one or more incoming updates.
- `PushResult.OBSOLETE` — `resolveConflicts` returned `null` meaning the new updates obsoleted the pending one.

Throws `NotInitializedException` when waiting for initialization, or `SyncProcessingException` if processing/conflict resolution fails.

#### `suspend fun isUp2Date(): Boolean`
Performs a read-only check returning `true` if this device is registered in `SYNCED` and no new update file exists for this device. Intentionally ignores `settleWindow` so newly uploaded updates are detected as well.

#### `suspend fun reset(): SyncResult`
Resets the device identity:
- Best-effort removes the old registry file and snapshots targeting the old device ID.
- Generates and persists a fresh UUID and key pairs in `SecureStorage`.
- If other devices remain, registers as `INITIALIZATION`, runs GC in case the removed device was holding back older updates, and returns `SyncResult.WaitingForInitialization`.
- If this was the last device, clears stale files in `updates/` and `init/`, registers as `SYNCED`, and returns `SyncResult.UpToDate`.

`SyncProcessor.commitChanges` is not invoked during `reset()`.
