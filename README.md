# Wavvon SDK for Java

[![Maven Central](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Frepo1.maven.org%2Fmaven2%2Fio%2Fgithub%2Fwavvon%2Fwavvon-sdk%2Fmaven-metadata.xml&query=%2F%2Flatest&label=maven-central)](https://central.sonatype.com/artifact/io.github.wavvon/wavvon-sdk)
[![CI](https://github.com/Wavvon/Wavvon-sdk-java/actions/workflows/ci.yml/badge.svg)](https://github.com/Wavvon/Wavvon-sdk-java/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Java](https://img.shields.io/badge/java-17%2B-007396)](pom.xml)
[![Status: community](https://img.shields.io/badge/status-community%20%2F%20experimental-orange)](#)

> **Community / experimental.** This SDK is maintained in-house on a
> best-effort basis until an outside maintainer volunteers. It still runs the
> shared conformance suite on every build, but it may lag the
> [TypeScript SDK](https://github.com/Wavvon/Wavvon-sdk-js), which is the
> reference.

Write programs that talk to a [Wavvon](https://github.com/Wavvon) hub: bots,
apps with slash commands and buttons, event consumers, mini-app hosts, and
receivers for outgoing webhooks.

A program on Wavvon is a client like any other: an Ed25519 keypair, the same
challenge-response login, the same permissions. There is no bot account. What
makes a program an *app* is a role carrying `apps.register`. The design this
library implements is
[sdk.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk.md) (tier 1).

- Java 17 or later. Ed25519, HMAC and HTTP/WebSocket come from the JDK.
- Depends on Jackson and `jakarta.annotation-api`. Two dependencies are
  optional and must be added by a program that uses them:
  [webrtc-java](https://github.com/devopvoid/webrtc-java) for voice (libwebrtc
  over JNI; Maven picks the native jar for Windows, Linux or macOS on
  x86_64/aarch64), and `httpmime` for the two multipart operations (file and
  soundboard upload).
- Blocking API, thread-safe: on Java 21+ call it from virtual threads.
- Apache-2.0, so a closed-source program can use it.

## Install

From Maven Central:

```xml
<dependency>
  <groupId>io.github.wavvon</groupId>
  <artifactId>wavvon-sdk</artifactId>
  <version>0.3.0</version>
</dependency>
<!-- only for voice -->
<dependency>
  <groupId>dev.onvoid.webrtc</groupId>
  <artifactId>webrtc-java</artifactId>
  <version>1.0.1</version>
</dependency>
```

## Quick start

```java
WavvonClient client = WavvonClient.builder("https://hub.example")
    .seed(System.getenv("WAVVON_SEED"))          // 32-byte Ed25519 seed, hex. Never sent anywhere.
    .inviteCode(System.getenv("WAVVON_INVITE"))  // only needed the first time, on an invite-only hub
    .build();

DispatchHandler handler = DispatchHandler.builder(client.info().publicKey())
    .onSlashCommand(inv -> AppResponse.reply("you said: " + inv.argsRaw()))
    .build();
HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);
server.createContext("/hook", handler.asHttpHandler());
server.start();

client.setAppProfile(
    AppProfile.named("Echo")
        .withWebhookUrl("https://bot.example/hook")
        // What the program needs to run, so an admin sees what is missing. Grants nothing.
        .withNeeds(List.of(AppNeed.of("messages.send"))));
client.setAppCommands(List.of(AppCommand.of("echo", "Repeat after me")));

EventStream events = client.connect();
events.on(WsEvent.MessageCreated.class, e ->
    System.out.println(e.message().getSender() + ": " + e.message().getContent()));
events.on(WsEvent.Unknown.class, e -> System.out.println("new frame type: " + e.rawType()));
```

A fuller one is [examples/.../EchoBot.java](examples/org/wavvon/sdk/examples/EchoBot.java).

## What is in it

| Piece | Entry point |
|---|---|
| Login (challenge, sign, verify) that renews itself | `WavvonClient`, `Auth`, `Identity` |
| Every REST route, generated from `openapi.yaml` | `new ChannelsApi(client.api())` and the other `org.wavvon.sdk.generated.api` classes |
| A raw request for anything the generated client gets wrong | `client.send(method, path, body)` |
| Retry with backoff on 429, 5xx, timeouts | built into both of the above; `Retry` |
| Capability checks | `client.hasCapability`, `client.requireCapability` |
| Keyset paging to the end of a list | `Pager` (an `Iterable`, and `stream()`) |
| WebSocket events with resume after reconnect | `client.connect()` -> `EventStream` |
| HTTP polling instead of a socket | `client.pollEvents(cursor, limit)` |
| App registration | `setAppProfile`, `setAppCommands`, `setAppSubscriptions`, `appRegistration` |
| Declared permission needs, read back with `held` per entry | `AppProfile.withNeeds` (null keeps, `List.of()` clears), `appRegistration` |
| Slash command and button webhooks | `DispatchHandler`, `Webhooks.verifyDispatch` |
| Outgoing webhook receiver | `Webhooks.verifyOutgoingWebhook` |
| Mini-app host | `EventStream.announceApp`, `dismissApp`, `sendMiniAppMessage` |
| Voice: E2E Opus in a voice room, proximity zones | `client.joinVoice(channelId)` -> `Voice` |
| Program identity: a control chain with this program as its only device, saved as a `wavvon.identity-keys` file | `ProgramIdentity.create`, `load`, `keyFileJson` |
| Home hubs and the device key, published only when you call (voice needs neither: its record travels in the join) | `client.devices().publishHomeHubs`, `publishDeviceKey` |
| Peers' chains and device keys checked and pinned (rollback refused, changes announced) | `client.devices().onChange`, `acceptIdentityHead`, `acceptDeviceKey`, `StateStore` |
| Identity notices on the socket | `WsEvent.IdentityControlChanged` (`devices().handleEvent` follows it), `IdentityRecoveryRequested`, `RecoveryApprovalRequested` |

`DispatchHandler.handle(method, headers, body)` is framework-agnostic; wire it
into Spring, Javalin or anything else in a few lines. `asHttpHandler()` adapts
it to the JDK's `com.sun.net.httpserver`.

## Voice

Voice needs a program identity. A bare key (`.seed(...)`, `Identity.fromSeed`)
signs in for REST, webhooks and the socket, but the hub wraps voice keys to a
device key certified by the identity's control chain, so `joinVoice` throws
`NoIdentityControlException` for a bare key.

```java
// First run: create the identity and keep the file. It holds private keys.
ProgramIdentity identity = ProgramIdentity.create("my bot");
Files.writeString(Path.of("bot.keys.json"), identity.keyFileJson());
// Later runs: ProgramIdentity.load(Files.readString(Path.of("bot.keys.json")))

WavvonClient client = WavvonClient.builder(hubUrl).identity(identity).build();
client.devices().publishHomeHubs(List.of(hubUrl));  // once, for DMs (voice needs no home hub)
```

The identity a hub sees is `identity.identityId()`; `identity.publicKey()` is
this device's subkey. The program is the only device and holds its own
controller key, with no recovery set up. Nothing about the identity is
published on its own: home hubs and the device key are written only by
`publishHomeHubs` and `publishDeviceKey` (or the first `joinVoice` after you
named home hubs). Pins (peers' chains and device keys) and this device's DH
secret live in a `StateStore` (`Builder.stateStore`; in memory by default, so
give it a persistent one to keep the device key and the pins across restarts).

```java
Voice voice = client.joinVoice(channelId);  // joins with the device record, opens WebRTC, offers the key
new Thread(() -> {
  for (VoiceEvent ev; (ev = voice.next()) != null; ) {
    if (ev instanceof VoiceEvent.Audio a) handle(a.from(), a.ts(), a.opus());
  }
}).start();
for (byte[] packet : opusPackets) voice.sendOpus(packet);  // exactly 20 ms each, paced
voice.setPosition("zone-1", 40, 60);                         // coalesced, at most one per 50 ms
voice.leave();
```

Opus passthrough only: `sendOpus` takes pre-encoded 20 ms packets (the TOC
byte is checked; a desktop listener cannot decode 40 or 60 ms) and refuses one
that would not fit 1200 bytes sealed. Received audio arrives as
`VoiceEvent.Audio` with the Opus packet; decoding and jitter buffering are the
program's. Mute, deafen, AFK moves and changed device keys are calls and events;
the SDK decides nothing. Design:
[sdk-voice.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk-voice.md).

## Capabilities each feature needs

Hubs say what they support in `GET /info` `capabilities`. The SDK checks those
strings and never compares version numbers. A feature the hub does not
advertise throws `UnsupportedByHubException`.

| Feature | Capability |
|---|---|
| `setAppProfile`, `setAppCommands`, `setAppSubscriptions`, `appRegistration`, embeds, game cards | `apps.register` |
| `needs` in `setAppProfile` (left out, not refused, on a hub without it) | `apps.needs` |
| `verifyDispatch` / `verifyOutgoingWebhook` (they require `X-Wavvon-Signature-V1`) | `webhooks.signedtimestamp` |
| Paging `GET /users`, `/conversations/{id}/messages`, `/admin/reports` | `list.cursor` |
| Paging bans, mutes, invites, pending, conversations, pins, polls | `list.cursor.lists` |
| `ping` / `pong` over the socket | `ws.ping` |
| `joinVoice` | `channels.voice`, `voice.webrtc` and `voice.devicekeys` |
| `publishDeviceKey` (and so the first `joinVoice`) | `identity.control` and `dms.devices` |

Login, REST, the socket and polling need no capability.

## Behaviour you can rely on

- **A transient failure is never an answer.** 429, 5xx, timeouts and dropped
  connections are retried with capped exponential backoff and jitter. If the
  budget runs out you get `HubUnavailableException`, not an empty list or a
  404. `RetryOptions.DEFAULTS.withMaxAttempts(Integer.MAX_VALUE)` waits forever.
- **Sessions renew themselves.** A 401 triggers one fresh login and a retry.
  `client.onStateChange` and `events.onStateChange` show when it is happening.
- **Unknown is delivered.** A socket frame or dispatch type this version does
  not model reaches you as `WsEvent.Unknown` / `Dispatch.UnknownDispatch` with
  the raw payload.
- **Missed events are replayed.** The event stream remembers the last
  `hub_event` seq and asks the hub to resume from it after every reconnect.
  If the gap is older than the hub keeps (72 hours) you get
  `WsEvent.ReplayUnavailable`. Register the app profile before `connect()`:
  the hub only pushes and replays events on a socket opened by a registered
  app.
- **The seed stays with you.** No call sends a seed or private key anywhere.
- **Nothing about your identity is published behind your back.** Home hubs and
  the device key are written only by `publishHomeHubs` and `publishDeviceKey`
  (or a `joinVoice` once you named home hubs). Voice needs no home hub.

## Conformance

Every signed byte sequence is checked against the shared wire vectors in
Wavvon-server (`crates/identity/wire-vectors.json`): the auth challenge, the
Ed25519 dispatch signature, the outgoing-webhook HKDF + HMAC, the control
chain (genesis, transfer, recovery with its evidence and WebAuthn), the subkey
cert, the home hub list, the device DH key record, and the voice key wrap (v2,
device to device) and packet seal. CI reads them from Wavvon-server at commit
`e079a4bcd31cb0a13e2631899c6a719dcb27c126`. A smoke test (`./mvnw -Psmoke
verify`) drives a real hub binary; the voice smoke
(`-Dsmoke.main=org.wavvon.sdk.smoke.VoiceSmoke`, against `WAVVON_SMOKE_HUB`
with the owner's key file in `WAVVON_SMOKE_KEYS`) puts two program identities
in one room.

The REST client was generated from Wavvon-docs at the commit in
[src/main/generated/SPEC_COMMIT](src/main/generated/SPEC_COMMIT).

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
