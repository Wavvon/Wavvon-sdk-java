package org.wavvon.sdk;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.NullNode;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

/**
 * A joined voice room ({@link WavvonClient#joinVoice(String)}), sdk-voice.md. It does what the
 * desktop and web clients do: signalling rides a WebSocket of the room's own, the audio a WebRTC
 * data channel, and every packet is sealed with a per-sender key wrapped to the device key each
 * listener joined with.
 *
 * <p>The SDK owns the mechanisms (key distribution and rotation, 20 ms pacing, the replay
 * watermark, the proximity rate limit). It decides nothing for the program: mute, deafen, AFK moves
 * and a changed device key are events and calls. Read events with {@link #next()} from one thread;
 * send from any.
 */
public final class Voice implements AutoCloseable {
  private static final double FRAME_MS = 20;
  private static final long FRAME_SAMPLES = 960;
  // A program this far behind is re-anchored instead of bursting to catch up.
  private static final int MAX_LAG_FRAMES = 3;
  // More than one position every 50 ms risks the hub's silent 30 ms rate drop.
  private static final double POSITION_EVERY_MS = 50;
  private static final double SPEAKING_IDLE_MS = 200;
  private static final long STEP_TIMEOUT_MS = 15_000;
  private static final SecureRandom RANDOM = new SecureRandom();
  // Items kept per peer while its record has not arrived.
  private static final int MAX_WAITING = 8;

  private final WavvonClient client;
  private final DeviceKeyRecord record;
  private final String me;
  private final LinkedBlockingQueue<WsEvent> inbox = new LinkedBlockingQueue<>();
  private final LinkedBlockingQueue<VoiceEvent> out = new LinkedBlockingQueue<>();
  // Socket sends, in order, off the caller's thread and out of the lock.
  private final ExecutorService io = Executors.newSingleThreadExecutor(daemon("wavvon-voice-io"));
  // Device checks and key wraps: never on the socket or WebRTC threads.
  private final ExecutorService work =
      Executors.newSingleThreadExecutor(daemon("wavvon-voice-keys"));
  private final ScheduledExecutorService tick =
      Executors.newSingleThreadScheduledExecutor(daemon("wavvon-voice-tick"));
  // The record each participant joined with and the chain presented beside it, by pubkey.
  private Map<String, Presented> records = new HashMap<>();
  // Each checked record, by pubkey/device_id: the device's key, or why the peer is skipped.
  private Map<String, Check> checked = new HashMap<>();
  // Bundles (and key requests, null) that came before the record they need.
  private Map<String, List<JsonNode>> waiting = new HashMap<>();
  private final Object gate = new Object();
  private final long t0 = System.nanoTime();

  private EventStream stream;
  private Thread loop;
  private String channelId;
  private int senderId;
  private boolean inRoom;
  private boolean maySpeak = true;
  private boolean muted;
  private boolean deafened;
  private Map<Integer, VoiceEvent.Participant> roster = new HashMap<>();
  private OwnKey own = new OwnKey(new byte[32], new byte[4], 0);
  private final Map<String, VoiceCrypto.Unwrapped> remote = new HashMap<>();
  private final Map<String, Long> marks = new HashMap<>();
  private List<VoiceEvent.Zone> zones = new ArrayList<>();
  private VoiceLink link;
  private Double pacingNext;
  private long pacingTs;
  private boolean speaking;
  private double lastSend;
  private String positionZone;
  private List<Double> position;
  private double lastPosition = Double.NEGATIVE_INFINITY;
  private boolean leaving;
  private volatile boolean stopped;

  private static final class OwnKey {
    final byte[] key;
    final byte[] salt;
    final long keyId;
    long ctr;

    OwnKey(byte[] key, byte[] salt, long keyId) {
      this.key = key;
      this.salt = salt;
      this.keyId = keyId;
    }

    OwnKey next() {
      byte[] k = new byte[32];
      byte[] s = new byte[4];
      RANDOM.nextBytes(k);
      RANDOM.nextBytes(s);
      return new OwnKey(k, s, keyId + 1);
    }
  }

  private record Presented(DeviceKeyRecord record, List<ControlRecord> chain) {}

  private record Check(byte[] key, Exception skip) {}

  private record Lookup(String deviceId, Check check) {}

  Voice(WavvonClient client, DeviceKeyRecord record, String channelId) {
    this.client = client;
    this.record = record;
    // How the roster names this program: its identity id.
    this.me = record.identityId();
    this.channelId = channelId;
  }

  /**
   * @return the room's channel. For a spawner room this is the spawned channel, not the one joined.
   */
  public String channelId() {
    synchronized (gate) {
      return channelId;
    }
  }

  /**
   * @return this program's relay id in the room
   */
  public int senderId() {
    synchronized (gate) {
      return senderId;
    }
  }

  /**
   * @return false when the relay drops what this program sends; {@link #sendOpus} then throws
   *     {@link VoiceException.Kind#MAY_NOT_SPEAK}
   */
  public boolean maySpeak() {
    synchronized (gate) {
      return maySpeak;
    }
  }

  /**
   * @return who is in the room, by sender id
   */
  public List<VoiceEvent.Participant> roster() {
    synchronized (gate) {
      return rosterLocked();
    }
  }

  /**
   * @return the room's zones
   */
  public List<VoiceEvent.Zone> zones() {
    synchronized (gate) {
      return List.copyOf(zones);
    }
  }

  /**
   * Waits for the next event.
   *
   * @return the event, or null once the room was left and every event was read
   */
  public VoiceEvent next() {
    while (true) {
      VoiceEvent e = poll(Duration.ofMillis(200));
      if (e != null) return e;
      if (stopped && out.isEmpty()) return null;
    }
  }

  /**
   * @param timeout how long to wait
   * @return the next event, or null if none arrived in time
   */
  public VoiceEvent poll(Duration timeout) {
    try {
      return out.poll(timeout.toMillis(), TimeUnit.MILLISECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new WavvonException("interrupted", e);
    }
  }

  /**
   * Local: the hub has no self-mute. Stops sending (calls still wait their slot) and ends the
   * speaking indication.
   *
   * @param muted muted or not
   */
  public void setMuted(boolean muted) {
    synchronized (gate) {
      this.muted = muted;
      if (muted && speaking) {
        speaking = false;
        post(frame("voice_speaking", "channel_id", channelId, "speaking", false));
      }
    }
  }

  /**
   * Local: stops delivering audio. Key distribution keeps running, so undeafening is instant.
   *
   * @param deafened deafened or not
   */
  public void setDeafened(boolean deafened) {
    synchronized (gate) {
      this.deafened = deafened;
    }
  }

  /**
   * Sends one 20 ms Opus packet, blocking until its slot on a monotonic clock. A source faster than
   * real time is slowed to it; one more than three frames behind is re-anchored, {@code ts} jumping
   * by the slots it missed.
   *
   * @param packet one Opus packet of exactly 20 ms
   * @throws VoiceException the packet is not 20 ms, too large, or the program cannot send now
   */
  public void sendOpus(byte[] packet) {
    int us;
    try {
      us = VoiceCrypto.opusDurationUs(packet);
    } catch (IllegalArgumentException e) {
      throw new VoiceException(VoiceException.Kind.BAD_FRAME, e.getMessage(), e);
    }
    if (us != 20_000) {
      throw new VoiceException(VoiceException.Kind.BAD_FRAME, us / 1000.0 + " ms, not 20 ms");
    }
    // The hub adds the 3-byte relay prefix on the way out.
    if (VoiceCrypto.HEADER + packet.length + VoiceCrypto.TAG + 3 > VoiceLink.MAX_PACKET) {
      throw new VoiceException(
          VoiceException.Kind.PACKET_TOO_LARGE,
          "a " + packet.length + "-byte packet does not fit one SCTP chunk");
    }
    double slot;
    long ts;
    synchronized (gate) {
      requireInRoom();
      if (!maySpeak) {
        throw new VoiceException(
            VoiceException.Kind.MAY_NOT_SPEAK, "this program may not speak in this room");
      }
      double now = now();
      double next = pacingNext != null ? pacingNext : now;
      if (now > next + FRAME_MS * MAX_LAG_FRAMES) {
        long missed = (long) Math.floor((now - next) / FRAME_MS);
        pacingTs = (pacingTs + FRAME_SAMPLES * missed) & 0xffffffffL;
        next = now;
      }
      slot = next;
      ts = pacingTs;
      pacingNext = next + FRAME_MS;
      pacingTs = (pacingTs + FRAME_SAMPLES) & 0xffffffffL;
    }
    long waitNanos = (long) ((slot - now()) * 1_000_000);
    if (waitNanos > 0) {
      try {
        TimeUnit.NANOSECONDS.sleep(waitNanos);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new WavvonException("interrupted", e);
      }
    }
    VoiceLink l;
    byte[] sealed;
    synchronized (gate) {
      requireInRoom();
      if (link == null) throw new VoiceException(VoiceException.Kind.NOT_IN_ROOM, "no audio link");
      if (muted) return;
      l = link;
      try {
        sealed = VoiceCrypto.packetSeal(own.key, own.salt, own.keyId, own.ctr++, ts, packet);
      } catch (GeneralSecurityException e) {
        throw new IllegalStateException(e);
      }
      lastSend = now();
      if (!speaking) {
        speaking = true;
        post(frame("voice_speaking", "channel_id", channelId, "speaking", true));
      }
    }
    l.send(sealed);
  }

  /**
   * The latest position in a zone of this room. At most one reaches the hub every 50 ms (it
   * silently drops one under 30 ms after the last); the newest is always the one sent. Checked
   * here, because the hub drops a bad one silently.
   *
   * @param zoneId the zone
   * @param position 2 or 3 coordinates, as the zone's coordinate system wants
   * @throws VoiceException no such zone, or the wrong number of coordinates
   */
  public void setPosition(String zoneId, double... position) {
    synchronized (gate) {
      VoiceEvent.Zone z =
          zones.stream()
              .filter(x -> x.zoneId().equals(zoneId))
              .findFirst()
              .orElseThrow(
                  () ->
                      new VoiceException(
                          VoiceException.Kind.UNKNOWN_ZONE, "no zone " + zoneId + " in this room"));
      int want =
          switch (z.coordinateSystem()) {
            case "2d" -> 2;
            case "3d" -> 3;
            default -> Math.max(1, Math.min(3, position.length));
          };
      if (position.length != want) {
        throw new VoiceException(
            VoiceException.Kind.BAD_POSITION,
            position.length + " coordinates, the zone wants " + want);
      }
      List<Double> p = new ArrayList<>();
      for (double d : position) p.add(d);
      positionZone = zoneId;
      this.position = p;
    }
  }

  /**
   * Creates a proximity zone; needs {@code channels.manage} on the channel.
   *
   * @param zoneId the new zone's id
   * @param name its name
   * @param coordinateSystem {@code 2d} or {@code 3d}
   * @param attenuation the hub's {@code {model, max_radius, ref_dist, rolloff}} object; null takes
   *     the defaults
   * @param creatorOnly whether only this program may stand in it
   */
  public void createZone(
      String zoneId,
      String name,
      String coordinateSystem,
      Map<String, Object> attenuation,
      boolean creatorOnly) {
    post(
        frame(
            "voice_zone_create",
            "zone_id",
            zoneId,
            "name",
            name,
            "coordinate_system",
            coordinateSystem,
            "attenuation",
            attenuation != null ? attenuation : Map.of(),
            "auth_mode",
            creatorOnly ? "creator_only" : "any_channel_member"));
  }

  /**
   * Destroys a zone of this room.
   *
   * @param zoneId the zone
   */
  public void destroyZone(String zoneId) {
    post(frame("voice_zone_destroy", "zone_id", zoneId));
  }

  /**
   * {@code voice_leave}, then the audio session and the room's socket close. Closing the session
   * alone would not leave the roster.
   */
  public void leave() {
    VoiceLink l;
    synchronized (gate) {
      if (stopped || leaving) return;
      leaving = true;
      inRoom = false;
      if (speaking) post(frame("voice_speaking", "channel_id", channelId, "speaking", false));
      post(frame("voice_leave", "channel_id", channelId));
      l = link;
      link = null;
    }
    if (l != null) l.close();
    io.shutdown();
    try {
      io.awaitTermination(2, TimeUnit.SECONDS);
      // Lets the hub read voice_leave before the socket closes.
      Thread.sleep(100);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
    shutdown();
  }

  /** Same as {@link #leave()}. */
  @Override
  public void close() {
    leave();
  }

  // ---- internals ----

  private static ThreadFactory daemon(String name) {
    return r -> {
      Thread t = new Thread(r, name);
      t.setDaemon(true);
      return t;
    };
  }

  private double now() {
    return (System.nanoTime() - t0) / 1_000_000.0;
  }

  private void requireInRoom() {
    if (!inRoom) throw new VoiceException(VoiceException.Kind.NOT_IN_ROOM, "not in a voice room");
  }

  private List<VoiceEvent.Participant> rosterLocked() {
    List<VoiceEvent.Participant> l = new ArrayList<>(roster.values());
    l.sort(Comparator.comparingInt(VoiceEvent.Participant::senderId));
    return List.copyOf(l);
  }

  private void emit(VoiceEvent e) {
    out.add(e);
  }

  private void fail(Exception e) {
    emit(new VoiceEvent.Error(e));
  }

  private void post(Map<String, Object> message) {
    try {
      io.execute(
          () -> {
            try {
              stream.send(message);
            } catch (RuntimeException e) {
              fail(e);
            }
          });
    } catch (RejectedExecutionException e) {
      // left
    }
  }

  private static Map<String, Object> frame(String type, Object... kv) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("type", type);
    for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
    return m;
  }

  void start() {
    stream = client.connect(null, inbox::add);
    while (!(nextEvent() instanceof WsEvent.Hello)) {
      // waiting for the greeting
    }
    establish();
    tick.scheduleAtFixedRate(this::housekeeping, 25, 25, TimeUnit.MILLISECONDS);
    loop = daemon("wavvon-voice").newThread(this::run);
    loop.start();
  }

  void shutdown() {
    VoiceLink l;
    synchronized (gate) {
      if (stopped) return;
      stopped = true;
      inRoom = false;
      l = link;
      link = null;
    }
    if (l != null) l.close();
    tick.shutdownNow();
    io.shutdownNow();
    work.shutdownNow();
    if (stream != null) stream.close();
    if (loop != null) loop.interrupt();
  }

  private WsEvent nextEvent() {
    WsEvent ev;
    try {
      ev = inbox.poll(STEP_TIMEOUT_MS, TimeUnit.MILLISECONDS);
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new VoiceException(VoiceException.Kind.NOT_IN_ROOM, "interrupted", e);
    }
    if (ev == null) {
      throw new VoiceException(VoiceException.Kind.TRANSPORT, "timed out waiting for the hub");
    }
    return ev;
  }

  private void run() {
    while (!stopped) {
      WsEvent ev;
      try {
        ev = inbox.poll(500, TimeUnit.MILLISECONDS);
      } catch (InterruptedException e) {
        return;
      }
      if (ev == null) continue;
      try {
        // A second hello: the socket dropped and came back, and the hub already ran leave_voice.
        // The old session is dead; join again.
        if (ev instanceof WsEvent.Hello) {
          rejoin();
        } else {
          handle(ev);
        }
      } catch (RuntimeException e) {
        if (!stopped) fail(e);
      }
    }
  }

  private void rejoin() {
    VoiceLink l;
    synchronized (gate) {
      inRoom = false;
      l = link;
      link = null;
    }
    if (l != null) l.close();
    emit(new VoiceEvent.Rejoining());
    establish();
  }

  /** {@code voice_join} on an open socket: joined, audio connected, key offered. */
  private void establish() {
    String requested = channelId();
    List<ControlRecord> ownChain = ((ProgramIdentity) client.identity()).chain().records();
    post(
        frame(
            "voice_join",
            "channel_id",
            requested,
            "device_record",
            record,
            "device_chain",
            ownChain));
    JsonNode joined;
    while (true) {
      WsEvent ev = nextEvent();
      if (ev instanceof WsEvent.Unknown u
          && "voice_joined".equals(u.rawType())
          && u.raw() instanceof JsonNode n) {
        joined = n;
        break;
      }
      if (ev instanceof WsEvent.CommandError e && "voice_join".equals(e.context())) {
        throw new VoiceException(VoiceException.Kind.REFUSED, e.message());
      }
    }

    VoiceLink l = VoiceLink.offer();
    // What arrives while the answer is awaited is kept, a key bundle above all: dropping it would
    // leave this room unable to open that speaker.
    List<WsEvent> deferred = new ArrayList<>();
    try {
      post(frame("voice_rtc_offer", "token", str(joined, "voice_token"), "sdp", l.offerSdp()));
      String answer;
      while (true) {
        WsEvent ev = nextEvent();
        if (ev instanceof WsEvent.Unknown u
            && "voice_rtc_answer".equals(u.rawType())
            && u.raw() instanceof JsonNode n) {
          answer = str(n, "sdp");
          break;
        }
        if (ev instanceof WsEvent.CommandError e && "voice_rtc_offer".equals(e.context())) {
          throw new VoiceException(VoiceException.Kind.REFUSED, e.message());
        }
        deferred.add(ev);
      }
      l.accept(answer, this::onDatagram, () -> onLinkClosed(l));
    } catch (RuntimeException e) {
      l.close();
      throw e;
    }

    Integer sid = u16(joined, "sender_id");
    if (sid == null) {
      l.close();
      throw new VoiceException(
          VoiceException.Kind.TRANSPORT, "voice_joined carries no valid sender_id");
    }
    List<VoiceEvent.Participant> participants = participants(joined.path("participants"));
    List<String> peers = new ArrayList<>();
    synchronized (gate) {
      String channel = str(joined, "channel_id");
      channelId = channel.isEmpty() ? requested : channel;
      senderId = sid;
      // The key id never goes back: a rejoin must not reuse a (sender, key_id) pair whose replay
      // watermark listeners still hold.
      own = own.next();
      // A hub without voice.talk omits the field; absence is not "muted".
      maySpeak = !joined.path("may_speak").isBoolean() || joined.path("may_speak").asBoolean();
      roster = new HashMap<>();
      for (VoiceEvent.Participant p : participants) roster.put(p.senderId(), p);
      records = new HashMap<>();
      checked = new HashMap<>();
      waiting = new HashMap<>();
      for (JsonNode x : joined.path("participants")) takeRecordLocked(x);
      remote.clear();
      marks.clear();
      pacingNext = null;
      speaking = false;
      link = l;
      inRoom = true;
      for (VoiceEvent.Participant p : participants) {
        if (!p.publicKey().equals(me)) peers.add(p.publicKey());
      }
    }
    offerTo(peers);
    for (WsEvent ev : deferred) handle(ev);
  }

  private void onLinkClosed(VoiceLink l) {
    boolean ours;
    synchronized (gate) {
      ours = link == l;
      if (ours) link = null;
      // After leave or during a rejoin the close is ours.
      ours &= inRoom;
    }
    if (ours) fail(new VoiceException(VoiceException.Kind.TRANSPORT, "voice data channel closed"));
    // This runs on a WebRTC thread, which must not dispose its own peer connection.
    try {
      work.execute(l::close);
    } catch (RejectedExecutionException e) {
      // shut down; close() already ran
    }
  }

  /**
   * Keeps the device record (and the chain beside it) of a roster entry, under the lock, and
   * replays what waited for it.
   */
  private void takeRecordLocked(JsonNode participant) {
    String pub = optStr(participant, "public_key");
    DeviceKeyRecord r = readRecord(participant);
    if (pub == null || r == null) return;
    List<ControlRecord> chain = readChain(participant);
    Presented had = records.get(pub);
    if (had != null && had.record().equals(r) && chain == null) return;
    records.put(pub, new Presented(r, chain));
    List<JsonNode> items = waiting.remove(pub);
    if (items == null) return;
    for (JsonNode item : items) {
      if (item != null) {
        unwrap(item);
      } else {
        offerTo(List.of(pub));
      }
    }
  }

  private void waitLocked(String pub, JsonNode item) {
    List<JsonNode> q = waiting.computeIfAbsent(pub, k -> new ArrayList<>());
    q.add(item);
    while (q.size() > MAX_WAITING) q.remove(0);
  }

  /**
   * The key of the device {@code pub} joined with, after its record is checked against the control
   * chain it presented (itself checked against the pin of {@code pub}) and the key pinned for that
   * device; with why the peer is skipped, if it is. Null when it joined without a record (or its
   * join is not seen yet). {@code deviceId}, when set, must be the device that joined. Runs on the
   * work thread, which is the only one that checks.
   */
  private Lookup deviceKey(String pub, String deviceId) {
    Presented p;
    String tag;
    synchronized (gate) {
      p = records.get(pub);
      if (p == null) return null;
      String joinedWith = p.record().deviceId();
      if (!deviceId.isEmpty() && !deviceId.equals(joinedWith)) {
        return new Lookup(
            joinedWith,
            new Check(
                null,
                new VoiceException(
                    VoiceException.Kind.PEER_KEY_REFUSED,
                    "the bundle names another device than the one that joined")));
      }
      tag = pub + "/" + joinedWith;
      Check cached = checked.get(tag);
      if (cached != null) return new Lookup(joinedWith, cached);
    }
    Check c = checkDevice(pub, p.record(), p.chain());
    synchronized (gate) {
      checked.putIfAbsent(tag, c);
    }
    return new Lookup(p.record().deviceId(), c);
  }

  private Check checkDevice(String pub, DeviceKeyRecord r, List<ControlRecord> chain) {
    try {
      if (!pub.equals(r.identityId())) throw new InvalidDeviceRecordException(pub);
      return client.devices().checkPresented(r, chain)
          ? new Check(Bytes.fromHex(r.dhPubkeyHex()), null)
          : new Check(
              null,
              new VoiceException(
                  VoiceException.Kind.PEER_KEY_REFUSED,
                  "the device's key changed since it was pinned"));
    } catch (InvalidDeviceRecordException
        | IdentityConflictException
        | ControlRollbackException
        | ControlChainException
        | RecipientHasNoDevicesException e) {
      return new Check(null, e);
    }
  }

  /**
   * Wraps the current sender key to the device each peer joined with and sends one offer. A peer
   * whose record is refused is skipped and reported; a keyless one gets nothing.
   */
  private void offerTo(List<String> to) {
    if (to.isEmpty()) return;
    try {
      work.execute(
          () -> {
            String channel;
            OwnKey key;
            synchronized (gate) {
              channel = channelId;
              key = own;
            }
            List<Map<String, Object>> bundles = new ArrayList<>();
            for (String pubkey : to) {
              try {
                Lookup lookup = deviceKey(pubkey, "");
                if (lookup == null) continue;
                Exception skip = lookup.check().skip();
                if (skip != null) {
                  emit(new VoiceEvent.KeySkipped(pubkey, skip.getMessage(), skip));
                  continue;
                }
                byte[] wrapKey =
                    client
                        .devices()
                        .derive(lookup.check().key(), Bytes.utf8(channel), VoiceCrypto.WRAP_INFO);
                byte[] nonce = new byte[12];
                RANDOM.nextBytes(nonce);
                byte[] ct = VoiceCrypto.keyWrap(wrapKey, key.key, key.salt, key.keyId, nonce);
                Map<String, Object> b = new LinkedHashMap<>();
                b.put("recipient_pubkey", pubkey);
                b.put("recipient_device_id", lookup.deviceId());
                b.put("ciphertext_hex", Bytes.toHex(ct));
                b.put("nonce_hex", Bytes.toHex(nonce));
                bundles.add(b);
              } catch (GeneralSecurityException e) {
                emit(new VoiceEvent.KeySkipped(pubkey, e.getMessage(), e));
              } catch (RuntimeException e) {
                if (!stopped) fail(e);
                return;
              }
            }
            if (!bundles.isEmpty()) {
              post(frame("voice_key_offer", "channel_id", channel, "bundles", bundles));
            }
          });
    } catch (RejectedExecutionException e) {
      // left
    }
  }

  private void unwrap(JsonNode raw) {
    // A bundle wrapped to another device of this identity is not this program's.
    if (!str(raw, "recipient_device_id").equals(record.deviceId())) return;
    String from = str(raw, "from_pubkey");
    String senderDevice = str(raw, "sender_device_id");
    byte[] ct;
    byte[] nonce;
    try {
      ct = Bytes.fromHex(str(raw, "ciphertext_hex"));
      nonce = Bytes.fromHex(str(raw, "nonce_hex"));
    } catch (IllegalArgumentException e) {
      return;
    }
    if (nonce.length != 12) return;
    try {
      work.execute(
          () -> {
            String channel;
            synchronized (gate) {
              channel = channelId;
              if (!records.containsKey(from)) {
                waitLocked(from, raw);
                return;
              }
            }
            VoiceCrypto.Unwrapped k;
            try {
              Lookup lookup = deviceKey(from, senderDevice);
              if (lookup == null) return;
              Exception skip = lookup.check().skip();
              if (skip != null) {
                emit(new VoiceEvent.KeySkipped(from, skip.getMessage(), skip));
                return;
              }
              byte[] wrapKey =
                  client
                      .devices()
                      .derive(lookup.check().key(), Bytes.utf8(channel), VoiceCrypto.WRAP_INFO);
              k = VoiceCrypto.keyUnwrap(wrapKey, ct, nonce);
            } catch (GeneralSecurityException e) {
              // A bundle that does not open is dropped: there is no key to use.
              return;
            } catch (RuntimeException e) {
              if (!stopped) fail(e);
              return;
            }
            synchronized (gate) {
              // A new key for this pair restarts its counter.
              for (VoiceEvent.Participant p : roster.values()) {
                if (p.publicKey().equals(from)) marks.remove(p.senderId() + "/" + k.keyId());
              }
              remote.put(from + "/" + k.keyId(), k);
            }
          });
    } catch (RejectedExecutionException e) {
      // left
    }
  }

  private void handle(WsEvent ev) {
    if (ev instanceof WsEvent.CommandError error) {
      String context = error.context() == null ? "" : error.context();
      if (context.equals("voice_position_update")) {
        emit(new VoiceEvent.PositionRefused(error.message()));
      } else if (context.startsWith("voice")) {
        fail(new VoiceException(VoiceException.Kind.REFUSED, context + ": " + error.message()));
      }
      return;
    }
    if (!(ev instanceof WsEvent.Unknown unknown)
        || unknown.rawType() == null
        || !unknown.rawType().startsWith("voice_")
        || !(unknown.raw() instanceof JsonNode raw)) {
      return;
    }
    String type = unknown.rawType();
    synchronized (gate) {
      // Messages about another room are not this session's.
      JsonNode c = raw.get("channel_id");
      if (c != null && c.isTextual() && !c.asText().equals(channelId)) return;
      switch (type) {
        case "voice_participant_joined" -> {
          VoiceEvent.Participant p = participant(raw.path("participant"));
          if (p != null) {
            takeRecordLocked(raw.path("participant"));
            roster.put(p.senderId(), p);
            emit(new VoiceEvent.Roster(rosterLocked()));
          }
        }
        case "voice_participant_left" -> {
          String left = str(raw, "public_key");
          // The hub tells the actor too: this program's own leave changes nothing here.
          if (left.equals(me)) return;
          records.remove(left);
          waiting.remove(left);
          roster
              .values()
              .removeIf(
                  p -> {
                    if (!p.publicKey().equals(left)) return false;
                    marks.keySet().removeIf(m -> m.startsWith(p.senderId() + "/"));
                    return true;
                  });
          remote.keySet().removeIf(r -> r.startsWith(left + "/"));
          // Whoever left kept the key: a new one for the rest.
          own = own.next();
          emit(new VoiceEvent.Roster(rosterLocked()));
          List<String> rest = new ArrayList<>();
          for (VoiceEvent.Participant p : roster.values()) {
            if (!p.publicKey().equals(me)) rest.add(p.publicKey());
          }
          offerTo(rest);
        }
        case "voice_roster_update" -> {
          Map<Integer, VoiceEvent.Participant> old = roster;
          roster = new HashMap<>();
          for (VoiceEvent.Participant p : participants(raw.path("participants"))) {
            VoiceEvent.Participant o = old.get(p.senderId());
            if (p.deviceId().isEmpty() && o != null && o.publicKey().equals(p.publicKey())) {
              p =
                  new VoiceEvent.Participant(
                      p.publicKey(), p.senderId(), p.displayName(), o.deviceId());
            }
            roster.put(p.senderId(), p);
          }
          // An invisible joiner is announced to no one: the roster is where its record arrives.
          for (JsonNode entry : raw.path("participants")) takeRecordLocked(entry);
          emit(new VoiceEvent.Roster(rosterLocked()));
        }
        case "voice_participant_speaking" ->
            emit(
                new VoiceEvent.Speaking(
                    str(raw, "public_key"), raw.path("speaking").asBoolean(false)));
        case "voice_key_request" -> {
          String newcomer = str(raw, "new_pubkey");
          String newDevice = str(raw, "new_device_id");
          Integer nid = u16(raw, "new_sender_id");
          if (nid != null && !roster.containsKey(nid)) {
            roster.put(nid, new VoiceEvent.Participant(newcomer, nid, null, newDevice));
          }
          if (!newcomer.isEmpty() && !newcomer.equals(me) && !newDevice.isEmpty()) {
            Presented joinedWith = records.get(newcomer);
            if (joinedWith != null && joinedWith.record().deviceId().equals(newDevice)) {
              offerTo(List.of(newcomer));
            } else {
              waitLocked(newcomer, null);
            }
          }
        }
        case "voice_key_received" -> {
          Integer fid = u16(raw, "from_sender_id");
          if (fid != null && !roster.containsKey(fid)) {
            roster.put(
                fid,
                new VoiceEvent.Participant(
                    str(raw, "from_pubkey"), fid, null, str(raw, "sender_device_id")));
          }
          unwrap(raw);
        }
        case "voice_talk_granted" -> {
          if (str(raw, "public_key").equals(me)) {
            maySpeak = true;
            emit(new VoiceEvent.TalkGranted());
          }
        }
        case "voice_kicked" -> {
          // The hub already dropped us: no voice_leave, and no rejoin.
          if (str(raw, "channel_id").equals(channelId)) {
            emit(new VoiceEvent.Kicked());
            shutdown();
          }
        }
        case "voice_move" ->
            emit(
                new VoiceEvent.MoveRequested(
                    str(raw, "target_channel_id"),
                    str(raw, "target_channel_name"),
                    optStr(raw, "source_channel_id"),
                    optStr(raw, "event_id"),
                    raw.path("auto").asBoolean(false)));
        case "voice_zone_state" -> {
          zones = new ArrayList<>();
          for (JsonNode z : raw.path("zones")) {
            VoiceEvent.Zone zone = zone(z);
            if (zone != null) zones.add(zone);
          }
          emit(new VoiceEvent.Zones(List.copyOf(zones)));
        }
        case "voice_zone_created" -> {
          VoiceEvent.Zone created = zone(raw);
          if (created != null) {
            zones.removeIf(z -> z.zoneId().equals(created.zoneId()));
            zones.add(created);
            emit(new VoiceEvent.Zones(List.copyOf(zones)));
          }
        }
        case "voice_zone_destroyed" -> {
          String gone = str(raw, "zone_id");
          zones.removeIf(z -> z.zoneId().equals(gone));
          emit(new VoiceEvent.Zones(List.copyOf(zones)));
        }
        case "voice_position_updated" -> {
          String zoneId = str(raw, "zone_id");
          String who = str(raw, "pubkey");
          List<Double> pos = numbers(raw.path("position"));
          for (int i = 0; i < zones.size(); i++) {
            VoiceEvent.Zone z = zones.get(i);
            if (z.zoneId().equals(zoneId)) {
              Map<String, List<Double>> ps = new HashMap<>(z.positions());
              ps.put(who, pos);
              zones.set(
                  i,
                  new VoiceEvent.Zone(
                      z.zoneId(), z.name(), z.coordinateSystem(), z.attenuation(), Map.copyOf(ps)));
            }
          }
          emit(new VoiceEvent.Position(zoneId, who, pos));
        }
        case "voice_joined", "voice_rtc_answer" -> {
          // handled while joining
        }
        default -> emit(new VoiceEvent.Unknown(type, raw));
      }
    }
  }

  private void onDatagram(byte[] payload) {
    // sender_id[2] || packet_type[1] || key_id[4] || ctr[8] || ts[4] || AEAD
    if (payload.length < 3 + VoiceCrypto.HEADER + VoiceCrypto.TAG) return;
    ByteBuffer b = ByteBuffer.wrap(payload);
    int sid = Short.toUnsignedInt(b.getShort(0));
    boolean whisper = payload[2] == 1;
    long keyId = Integer.toUnsignedLong(b.getInt(3));
    long ctr = b.getLong(7);
    synchronized (gate) {
      VoiceEvent.Participant from = roster.get(sid);
      if (deafened || from == null) return;
      VoiceCrypto.Unwrapped k = remote.get(from.publicKey() + "/" + keyId);
      if (k == null) return;
      String mark = sid + "/" + keyId;
      Long seen = marks.get(mark);
      if (seen != null && Long.compareUnsigned(ctr, seen) <= 0) return;
      VoiceCrypto.Opened opened;
      try {
        opened = VoiceCrypto.packetOpen(k.senderKey(), k.nonceSalt(), payload, 3);
      } catch (GeneralSecurityException e) {
        return;
      }
      // The watermark moves only for a packet that opened: a forged one must not be able to lock
      // the real sender out.
      marks.put(mark, ctr);
      emit(
          new VoiceEvent.Audio(
              from.publicKey(), sid, keyId, opened.ts(), ctr, whisper, opened.opus()));
    }
  }

  /**
   * Every 25 ms: end a transmission that went quiet, and send the trailing position once the hub's
   * limit is safely behind.
   */
  private void housekeeping() {
    synchronized (gate) {
      if (!inRoom) return;
      double now = now();
      if (speaking && now - lastSend > SPEAKING_IDLE_MS) {
        speaking = false;
        post(frame("voice_speaking", "channel_id", channelId, "speaking", false));
      }
      if (position != null && now - lastPosition >= POSITION_EVERY_MS) {
        post(frame("voice_position_update", "zone_id", positionZone, "position", position));
        position = null;
        lastPosition = now;
      }
    }
  }

  // ---- JSON ----

  private static String str(JsonNode e, String name) {
    String s = optStr(e, name);
    return s == null ? "" : s;
  }

  private static String optStr(JsonNode e, String name) {
    JsonNode v = e.get(name);
    return v != null && v.isTextual() ? v.asText() : null;
  }

  private static Integer u16(JsonNode e, String name) {
    JsonNode v = e.get(name);
    if (v == null || !v.isIntegralNumber()) return null;
    long n = v.asLong();
    return n >= 0 && n <= 0xffff ? (int) n : null;
  }

  private static List<Double> numbers(JsonNode e) {
    List<Double> out = new ArrayList<>();
    for (JsonNode x : e) if (x.isNumber()) out.add(x.asDouble());
    return List.copyOf(out);
  }

  private static VoiceEvent.Participant participant(JsonNode e) {
    String key = optStr(e, "public_key");
    Integer id = u16(e, "sender_id");
    if (key == null || id == null) return null;
    DeviceKeyRecord r = readRecord(e);
    return new VoiceEvent.Participant(
        key, id, optStr(e, "display_name"), r == null ? "" : r.deviceId());
  }

  /** The device record a participant joined with, as the hub relays it; null when absent or bad. */
  private static DeviceKeyRecord readRecord(JsonNode e) {
    JsonNode r = e.get("device_record");
    if (r == null || !r.isObject()) return null;
    try {
      DeviceKeyRecord record = Json.MAPPER.treeToValue(r, DeviceKeyRecord.class);
      return record != null && record.deviceId() != null && !record.deviceId().isEmpty()
          ? record
          : null;
    } catch (JsonProcessingException | IllegalArgumentException | NullPointerException x) {
      return null;
    }
  }

  /** The control chain a participant joined with; null when absent or malformed. */
  private static List<ControlRecord> readChain(JsonNode e) {
    JsonNode c = e.get("device_chain");
    if (c == null || !c.isArray()) return null;
    try {
      List<ControlRecord> out = new ArrayList<>();
      for (JsonNode x : c) out.add(Json.MAPPER.treeToValue(x, ControlRecord.class));
      return out;
    } catch (JsonProcessingException | IllegalArgumentException | NullPointerException x) {
      return null;
    }
  }

  private static List<VoiceEvent.Participant> participants(JsonNode a) {
    List<VoiceEvent.Participant> out = new ArrayList<>();
    for (JsonNode e : a) {
      VoiceEvent.Participant p = participant(e);
      if (p != null) out.add(p);
    }
    return out;
  }

  private static VoiceEvent.Zone zone(JsonNode e) {
    String id = optStr(e, "zone_id");
    if (id == null) return null;
    Map<String, List<Double>> positions = new HashMap<>();
    e.path("positions")
        .fields()
        .forEachRemaining(p -> positions.put(p.getKey(), numbers(p.getValue())));
    JsonNode attenuation = e.has("attenuation") ? e.get("attenuation") : NullNode.getInstance();
    return new VoiceEvent.Zone(
        id, str(e, "name"), str(e, "coordinate_system"), attenuation, Map.copyOf(positions));
  }
}
