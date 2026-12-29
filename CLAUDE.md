# CLAUDE.md

Guidance for working in this repo: `io.github.wavvon:wavvon-sdk` (Java package `org.wavvon.sdk`), the Java SDK for
programs (bots and apps) that talk to a Wavvon hub. The design is
[sdk.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk.md); this is
its tier 1. Hub code lives in
[Wavvon-server](https://github.com/Wavvon/Wavvon-server), the REST spec and
protocol docs in [Wavvon-docs](https://github.com/Wavvon/Wavvon-docs). The
TypeScript SDK, [Wavvon-sdk-js](https://github.com/Wavvon/Wavvon-sdk-js), is the
reference for behaviour; this one mirrors its surface in idiomatic Java.

**Status: community / experimental**, maintained in-house on a best-effort
basis until an outside maintainer volunteers. It still runs the conformance
suite and the smoke test like the others.

## Commands

```sh
sh scripts/check                 # ./mvnw -B verify: build, tests, conformance, spotless check. Must pass before a commit.
./mvnw spotless:apply            # google-java-format (hand-written code and examples only)
./mvnw test -Dtest=PagerTest     # one test class
sh scripts/generate [<Wavvon-docs checkout>] [<git-ref>]   # regenerate the REST client
./mvnw -B -Psmoke verify         # real hub binary, see below
```

JDK 17+ (the build targets `--release 17`). The Maven Wrapper fetches Maven;
no local install needed.

Code comments in English, only where the why is not obvious; Javadoc on every
public type and member (check with `javac -Xdoclint:all/protected` over
`src/main/java`). No comments in GitHub Actions workflow files: explain choices
in the commit message.

## Layout

1. **Generated REST** - `src/main/generated/java/org/wavvon/sdk/generated`,
   openapi-generator (`java` generator, `native` HttpClient library, Jackson)
   output from Wavvon-docs `openapi.yaml`, produced by `scripts/generate`
   through the `generate` Maven profile. Committed; build-helper adds it as a
   source root. `src/main/generated/SPEC_COMMIT` records the docs commit.
   The spec is used unpatched: every integer the hub sends as i64 carries
   `format: int64` there (a bare integer becomes `Integer`), and a spec the
   generator cannot use is a Wavvon-docs bug. The script only
   rewrites the generated response decoding to UTF-8 (the templates use the
   platform charset). Never edit the generated code by hand.
2. **Hand-written core** - `src/main/java/org/wavvon/sdk`:
   - `Identity` the sealed base of what signs in: a bare key (`SeedIdentity`,
     `Ed25519Key`: Ed25519 from the JDK, public key derived by feeding the seed
     to the key pair generator) or a `ProgramIdentity` (a control chain whose
     only device is the program, the `wavvon.identity-keys` v1 key file the
     JS, Go, Python and .NET SDKs share); `ControlChain` + `ControlRecord` the
     chain (verify, era, fork, compare); `RecoveryEvidence` + `WebAuthn`
     recovery evidence, verify only (a peer's chain may hold a recovery);
     `Wire` the subkey cert, home hub list and device key record bytes;
     `Devices` home hubs, the device key and its publication, and the pins of
     peers' chains and device keys (`StateStore`); `Auth` challenge rules and
     login; `Retry` +
     `RetryOptions` backoff and the transient rule; `WavvonClient` the session,
     capabilities, app registration, polling and the raw `send` escape hatch;
     `SessionHttpClient` the delegating `HttpClient` the generated `ApiClient`
     is built on (bearer, retry, one re-login on 401), so generated calls and
     `send` behave the same; `Pager`; `WsEvent` frame records and `parse`;
     `EventStream` the reconnecting socket (JDK WebSocket behind a small
     package-private seam the tests fake); `Webhooks` the verifiers and HKDF;
     `Dispatch` + reply records (`AppResponse`, `ComponentResponse`, `Embed`,
     `ComponentRow`); `DispatchHandler` the framework-agnostic webhook handler
     with a `com.sun.net.httpserver` adapter.
   - Voice (sdk-voice.md): `X25519` (JDK XDH) for this install's random
     device key, which `Devices` keeps in the `StateStore`; `VoiceCrypto` key
     wrap v2 (device to device), packet seal and the Opus TOC check; `Voice`
     the room (keys and
     rotation, pacing, replay watermark, zones, events as `VoiceEvent`);
     `VoiceLink` its only WebRTC code (webrtc-java, libwebrtc over JNI, an
     optional dependency: `joinVoice` checks it is there first).
   - `Json.MAPPER`: snake_case naming, unknown fields ignored, nulls left out.
     Records are camelCase and map to the wire through it.
3. **Tests** - `src/test/java` (JUnit 5). HTTP is faked with a real
   `com.sun.net.httpserver.HttpServer` on loopback (`TestHub`); the event
   stream with a fake socket factory. `ConformanceTest` reads Wavvon-server
   `crates/identity/wire-vectors.json` (`WAVVON_WIRE_VECTORS`, relative to the
   repo root, default `../../server/...`). Strings starting with `@` refer to
   `fixtures`. It is never copied into this repo. Missing file: loud skip
   locally, failure when `CI` is set.
4. **Examples** - `examples/` is compiled as a test source, so it cannot rot.

## Rules the SDK must keep (sdk.md §5, §6)

- **Capabilities, never versions.** Gate features on `GET /info`
  `capabilities` and throw `UnsupportedByHubException`. Never compare `version`.
- **429 is "not now", never "no".** Retry 429/5xx/timeouts/`IOException`s
  with capped exponential backoff and jitter. On exhaustion throw
  `HubUnavailableException`; never turn a transient failure into an empty
  list, "not found", or any other definitive answer. A pager page that fails
  must throw, not end the list. Only `IOException`s count as transient:
  `AuthSchemeException` and the like propagate at once.
- **Unknown is loud.** Unknown socket frames and dispatch types are delivered
  as `WsEvent.Unknown` / `Dispatch.UnknownDispatch` with the raw payload,
  never dropped. A known type whose shape does not parse is also delivered as
  unknown.
- **Re-auth on its own**, with the state observable (`onStateChange`).
  Concurrent callers share one login (a lock plus the stale-token check).
- **Auth challenge**: `scheme: "tagged-v2"` -> sign
  `"wavvon/auth-challenge/v2\0" || u32le(len) || server_pubkey || challenge`,
  where `server_pubkey` is the hub's own `GET /info` `public_key`, never a key
  from the challenge response (Wavvon-server#294). `"tagged-v1"` (older hubs)
  -> sign `"wavvon/auth-challenge/v1\0" || challenge`. No scheme or an unknown
  one -> `AuthSchemeException`. Never sign the raw challenge
  (Wavvon-server#199). The challenge is exactly 32 bytes.
- **Never send the seed** or any private key anywhere. Never invent a wire
  format: signed bytes come from wire-format.md and the vectors; a new one is
  a server-side change first. Never model a bot as an account or send
  `is_bot`. Tier 1 is community-axis only (no DMs E2E, pairing, recovery
  calls). Home hubs and the device key are published only by an explicit
  call (or a voice join once the program named its home hubs), never on
  their own. Voice never needs a home hub: the device record travels inline
  in `voice_join` (`Devices.voiceRecord`).

Code is authoritative over docs. When they disagree, follow the hub code and
report the doc bug to Wavvon-docs.

## Facts verified against the hub that the docs get wrong or omit

- The challenge is hex. The hub removes the pending challenge when verify
  reads it, so a transient verify failure restarts from a fresh challenge
  (the whole challenge+verify pair is one retry unit).
- `resume` and `hub_event` push only work on a socket whose identity had an
  app profile **when it connected**. Register first, then `connect()`.
- Replay can re-deliver: live events that arrive during a replay are flushed
  after it, so drop `seq <= lastSeq`.
- The app side of a mini-app sends `app_announce` / `app_dismiss` and talks to
  players with `mini_app_message` + `to_pubkey`; players arrive with
  `from_pubkey`. `app_join` is answered by the hub, not the app.
- Paging: a bare array plus `limit` (default 100, max 500) and `cursor` = key
  of the previous page's last row; the key differs per endpoint (`code`,
  `public_key`, `id`), hence the key function. A hub that ignores the cursor
  is detected. Channel messages too since Wavvon-server#184.
- Outgoing-webhook HKDF input is the **decoded** secret bytes (the admin sees
  base64url without padding); the HMAC key is the 32 HKDF bytes, not hex.
- Voice needs a program identity: `voice_join` carries the device record and
  the control chain (`device_chain`), and voice keys are wrapped to the
  device key each listener joined with (`voice_key_wrap_v2`). The hub relays
  `device_record`/`device_chain` on `voice_participant_joined` and on
  `voice_roster_update` (the only place an invisible joiner's record shows
  up), and sends `voice_participant_left` to the actor too.
- `POST /identity/{id}/control` and `/designation` are unauthenticated but
  answer 403 on a hub that never met the identity: log in there first.
- `GET /me/events` reads the audit log (Wavvon-server#183): `hub_event`
  envelopes after a `seq` cursor, 410 outside the 72-hour window, no ack.
- The JDK `WebSocket` may deliver the first frame (`hello`) before
  `buildAsync` completes, so the socket handed to the listener comes from
  `onOpen`, not from the future.
- The voice room needs its own socket with its listener in place before the
  first `hello` (`WavvonClient.connect(sinceSeq, first)`): a second `hello`
  means the hub already ran `leave_voice`, so the room rejoins on it.
- The voice offer goes out only after ICE gathering is complete (the hub is
  ICE-lite and takes no trickle), and every event that arrives while waiting
  for `voice_rtc_answer` is kept and handled after: a dropped
  `voice_key_received` leaves that speaker unreadable.
- webrtc-java calls back on libwebrtc threads, which must not dispose their
  own peer connection: a closed link is disposed from another thread. The
  factory uses `HeadlessAudioDeviceModule`, so no sound card is touched.
  Only `VoiceLink` loads the natives; the unit tests never do.
- The `native` generator imports Apache httpmime into every API class after
  the first one with a multipart operation (a template state leak), so
  `httpmime` is an optional dependency rather than something to strip.

## Smoke test

`src/test/java/org/wavvon/sdk/smoke/Smoke.java`, run by `./mvnw -Psmoke
verify` in its own JVM. With `WAVVON_SMOKE_HUB` (+ `WAVVON_SMOKE_INVITE` for an
invite whose role grants `apps.register`, optional `WAVVON_SMOKE_CHANNEL`) it
uses that hub. Without it, it copies the hub binary (`WAVVON_HUB_BIN`, default
a sibling Wavvon-server checkout's `target/debug/wavvon-hub`) to a temp dir so
the build output is never locked, boots it on a fresh database
`wavvon_sdk_java_smoke` in a PostgreSQL docker container
(`WAVVON_PG_CONTAINER`, default `wavvon-pg`) with
`WAVVON_ALLOW_PRIVATE_WEBHOOKS=true`, sets up a role, invite and channel as
owner through the generated client, runs the smoke, kills only that process
tree and drops the database. In-process tests have missed every cross-process
bug this project has had: run it when touching auth, the socket or webhooks.

`src/test/java/org/wavvon/sdk/smoke/VoiceSmoke.java` needs a running hub
(`WAVVON_SMOKE_HUB`) whose owner is the program identity in the key file
`WAVVON_SMOKE_KEYS` (a missing file is created, and the smoke prints the
identity id to start the hub with):
`./mvnw -B -Psmoke verify -Dsmoke.main=org.wavvon.sdk.smoke.VoiceSmoke`. Two
program identities (A names the hub as home hub, B names none) share a room and must open
each other's frames byte for byte, then a refused 40 ms packet, key rotation after a leave, position coalescing and a
refused position.

## Git

Work on `develop`; `main` is for releases. Commit in logical steps.
