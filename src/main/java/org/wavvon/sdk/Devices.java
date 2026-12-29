package org.wavvon.sdk;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * A program's device layer (multi-device-dms.md, identity-control.md §6 and §8), community-axis
 * only: this install's random X25519 device key and its signed record, the explicit home hub list,
 * and the checks of the peers' records against their control chains, each chain pinned (id,
 * sequence, head) and never allowed to go back. Get it from {@link WavvonClient#devices()}.
 *
 * <p>Nothing here runs on its own. The program names its home hubs with {@link
 * #publishHomeHubs(List)} and publishes its device key with {@link #publishDeviceKey()}, which
 * throws {@link NoHomeHubException} until a home hub is named. Voice needs no home hub ({@link
 * #voiceRecord()}). Every call blocks the calling thread.
 */
public final class Devices {
  private static final SecureRandom RANDOM = new SecureRandom();

  private final WavvonClient client;
  private final StateStore store;
  private final String label;
  private final Object lock = new Object();
  private final Object publishLock = new Object();
  private final List<Consumer<DeviceEvent>> handlers = new CopyOnWriteArrayList<>();
  private volatile DeviceKeyRecord published;

  Devices(WavvonClient client, StateStore store, String label) {
    this.client = client;
    this.store = store;
    this.label = label == null ? "" : label;
  }

  /**
   * @param fn called for each {@link DeviceEvent}, on the thread that noticed it; must not block
   * @return a handle that removes the listener
   */
  public Runnable onChange(Consumer<DeviceEvent> fn) {
    handlers.add(fn);
    return () -> handlers.remove(fn);
  }

  /**
   * @return the identity id this program belongs to; empty for a bare key
   */
  public String ownIdentity() {
    return client.identity() instanceof ProgramIdentity p ? p.identityId() : "";
  }

  private ProgramIdentity ident() {
    if (client.identity() instanceof ProgramIdentity p) return p;
    throw new NoIdentityControlException();
  }

  private String ownHub() {
    return client.hubUrl();
  }

  private void emit(DeviceEvent e) {
    for (Consumer<DeviceEvent> fn : handlers) fn.accept(e);
  }

  private static long now() {
    return Instant.now().getEpochSecond();
  }

  private static String path(String identityId, String rest) {
    return "/identity/" + URLEncoder.encode(identityId, StandardCharsets.UTF_8) + rest;
  }

  private static String trimSlash(String s) {
    return s.replaceAll("/+$", "");
  }

  private <T> T getJson(String key, TypeReference<T> type) {
    String raw = store.get(key);
    if (raw == null) return null;
    try {
      return Json.MAPPER.readValue(raw, type);
    } catch (JsonProcessingException e) {
      throw new WavvonException("state " + key + " is not valid: " + e.getOriginalMessage(), e);
    }
  }

  private void setJson(String key, Object value) {
    store.set(key, Json.string(value));
  }

  // ---- home hubs ----

  /**
   * The home hub list {@code hub} holds for the identity, checked against {@code chain}; null when
   * it holds none. A list that is not live under the chain is an error: the hub is not trusted with
   * it.
   */
  private HomeHubList designation(String hub, ControlChain chain, boolean quick) {
    String body;
    try {
      body = client.hubCall(hub, "GET", path(chain.identityId(), "/designation"), null, quick);
    } catch (HubException e) {
      if (e.status() == 404) return null;
      throw e;
    }
    HomeHubList list = null;
    try {
      list = body == null ? null : Json.MAPPER.readValue(body, HomeHubList.class);
    } catch (JsonProcessingException | IllegalArgumentException | NullPointerException e) {
      // checked below
    }
    if (list == null || !Wire.verifyHomeHubList(list, chain)) {
      throw new HubException(
          200, "the home hub list is not live under the identity's control chain");
    }
    return list;
  }

  /**
   * The home hubs the program named, read from its hub and checked against its chain. Nothing is
   * chosen here: with none named this throws {@link NoHomeHubException}.
   *
   * @return the hub URLs, in order of preference
   * @throws NoIdentityControlException the client signs in with a bare key
   * @throws NoHomeHubException no home hub was named
   */
  public List<String> homeHubs() {
    ControlChain chain = ident().chain();
    HomeHubList list;
    try {
      list = designation(ownHub(), chain, false);
    } catch (WavvonException e) {
      List<String> cached = getJson("home/own", new TypeReference<List<String>>() {});
      if (cached != null && !cached.isEmpty()) return List.copyOf(cached);
      throw e;
    }
    if (list == null || list.hubs().isEmpty()) throw new NoHomeHubException();
    List<String> hubs = new ArrayList<>();
    for (String h : list.hubs()) hubs.add(trimSlash(h));
    setJson("home/own", hubs);
    return List.copyOf(hubs);
  }

  /**
   * Names the identity's home hubs, in order of preference: the master signs the list and writes it
   * to every hub in it, after the control chain each hub needs to check it. Each hub must have met
   * the identity (the program signed in there once). This is the program's own decision: the SDK
   * never names a home hub by itself.
   *
   * @param hubs the hub URLs, in order of preference
   * @return what was written where
   * @throws NoIdentityControlException the client signs in with a bare key
   * @throws NotMasterException this device is not the master
   * @throws IllegalArgumentException no hub was named
   * @throws WavvonException no hub took the list
   */
  public HomeHubsPublished publishHomeHubs(List<String> hubs) {
    List<String> urls = new ArrayList<>();
    for (String h : hubs) {
      String t = trimSlash(h);
      if (!t.isEmpty() && !urls.contains(t)) urls.add(t);
    }
    if (urls.isEmpty()) throw new IllegalArgumentException("name at least one home hub");
    ProgramIdentity.Master master = ident().master("choose the home hubs");
    ControlChain chain = master.chain();
    // A hub takes a chain only for an identity it has met: sign in here first.
    client.login();
    long current = 0;
    List<String> probe = new ArrayList<>();
    probe.add(ownHub());
    probe.addAll(urls);
    for (String hub : probe) {
      try {
        HomeHubList l = designation(hub, chain, true);
        if (l != null) current = Math.max(current, l.sequence());
      } catch (WavvonException e) {
        // a hub that cannot answer holds no higher list we could know of
      }
    }
    HomeHubList list =
        Wire.buildHomeHubList(
            master.sign(), chain.identityId(), chain.sequence(), urls, now(), current + 1);
    List<String> accepted = new ArrayList<>();
    Map<String, RuntimeException> failed = new LinkedHashMap<>();
    for (String hub : urls) {
      try {
        client.hubCall(hub, "POST", path(chain.identityId(), "/control"), chain.records(), false);
        client.hubCall(hub, "POST", path(chain.identityId(), "/designation"), list, false);
        accepted.add(hub);
      } catch (WavvonException e) {
        failed.put(hub, e);
      }
    }
    if (accepted.isEmpty()) {
      RuntimeException first = failed.get(urls.get(0));
      throw new WavvonException("no hub took the home hub list: " + first.getMessage(), first);
    }
    setJson("home/own", urls);
    published = null;
    return new HomeHubsPublished(list, List.copyOf(accepted), Map.copyOf(failed));
  }

  // ---- this device ----

  record StoredKey(
      String deviceId, String secretHex, String label, long issuedAt, long recoverySeq) {}

  private StoredKey storedKey() {
    ProgramIdentity id = ident();
    long era = id.chain().lastRecovery();
    synchronized (lock) {
      StoredKey k = getJson("device/self", new TypeReference<StoredKey>() {});
      // A recovery gives every device a new id.
      if (k != null && k.recoverySeq() == era) return k;
      byte[] deviceId = new byte[16];
      byte[] secret = new byte[32];
      RANDOM.nextBytes(deviceId);
      RANDOM.nextBytes(secret);
      StoredKey made =
          new StoredKey(
              Bytes.toHex(deviceId),
              Bytes.toHex(secret),
              label.isEmpty() ? id.deviceLabel() : label,
              now(),
              era);
      setJson("device/self", made);
      return made;
    }
  }

  private static java.security.PrivateKey dhKey(StoredKey k) {
    try {
      return X25519.privateKey(Bytes.fromHex(k.secretHex()));
    } catch (GeneralSecurityException | IllegalArgumentException | NullPointerException e) {
      throw new WavvonException("the stored device key is not 32 bytes", e);
    }
  }

  private static String dhPublic(StoredKey k) {
    try {
      return Bytes.toHex(X25519.publicKey(dhKey(k)));
    } catch (GeneralSecurityException e) {
      throw new WavvonException("the stored device key is not usable", e);
    }
  }

  /**
   * @return this install's device id and X25519 public key, made on first use (and again after a
   *     recovery)
   * @throws NoIdentityControlException the client signs in with a bare key
   */
  public OwnDeviceKey ownKey() {
    StoredKey k = storedKey();
    return new OwnDeviceKey(k.deviceId(), dhPublic(k), k.label());
  }

  /**
   * @return this device's record, signed by its subkey
   * @throws NoIdentityControlException the client signs in with a bare key
   */
  public DeviceKeyRecord ownRecord() {
    StoredKey k = storedKey();
    ProgramIdentity id = ident();
    return Wire.buildDeviceKeyRecord(
        id, id.cert(), k.deviceId(), dhPublic(k), k.label(), k.issuedAt());
  }

  /** HKDF-SHA256 over X25519(this device's secret, peer). */
  byte[] derive(byte[] peer, byte[] salt, byte[] info) throws GeneralSecurityException {
    return X25519.derive(dhKey(storedKey()), peer, salt, info);
  }

  /**
   * Makes sure the device key is published: its record on every home hub. Done once per client;
   * {@link #publishDeviceKey()} forces it again.
   *
   * @return the published record
   * @throws NoIdentityControlException the client signs in with a bare key
   * @throws NoHomeHubException the identity has no home hub yet
   * @throws DeviceDetachedException the hubs say this device was detached or retired
   * @throws UnsupportedByHubException the hub lacks {@code identity.control} or {@code dms.devices}
   */
  public DeviceKeyRecord ensurePublished() {
    return publish(false);
  }

  /**
   * Publishes this device's key record on its own hub and every home hub and reports the device in
   * use. The program calls it once its home hubs are named; nothing calls it on a schedule.
   *
   * @return the published record
   * @throws NoIdentityControlException the client signs in with a bare key
   * @throws NoHomeHubException the identity has no home hub yet
   * @throws DeviceDetachedException the hubs say this device was detached or retired
   * @throws UnsupportedByHubException the hub lacks {@code identity.control} or {@code dms.devices}
   */
  public DeviceKeyRecord publishDeviceKey() {
    return publish(true);
  }

  /**
   * The record a voice join carries. Voice needs no home hub: the record travels inline in {@code
   * voice_join}, and the hub and every peer check it against the chain sent with it. With a home
   * hub it is also published, as for DMs; without one it is only checked against the own chain.
   *
   * @return this device's signed record
   * @throws NoIdentityControlException the client signs in with a bare key
   * @throws DeviceDetachedException this device's cert is no longer live, or the hubs say it was
   *     detached or retired
   * @throws UnsupportedByHubException the hub lacks {@code identity.control} or {@code dms.devices}
   */
  public DeviceKeyRecord voiceRecord() {
    try {
      return ensurePublished();
    } catch (NoHomeHubException e) {
      ProgramIdentity id = ident();
      if (!id.chain().certIsLive(id.cert())) throw new DeviceDetachedException(ownKey().deviceId());
      return ownRecord();
    }
  }

  private static boolean detached(HubException e, boolean orRetired) {
    return e.status() == 409
        && e.body() != null
        && (e.body().contains("device_detached")
            || (orRetired && e.body().contains("device_retired")));
  }

  private DeviceKeyRecord publish(boolean refresh) {
    synchronized (publishLock) {
      DeviceKeyRecord done = published;
      if (!refresh && done != null) return done;
      ProgramIdentity id = ident();
      client.requireCapability("identity.control");
      client.requireCapability("dms.devices");
      if (!id.chain().certIsLive(id.cert())) throw new DeviceDetachedException(ownKey().deviceId());
      List<String> homes = homeHubs();
      DeviceKeyRecord record = ownRecord();
      String own = ownHub();
      List<String> targets = new ArrayList<>();
      targets.add(own);
      for (String h : homes) if (!h.equals(own)) targets.add(h);
      for (String hub : targets) {
        try {
          client.hubCall(
              hub,
              "PUT",
              path(record.identityId(), "/device-keys"),
              Map.of("record", record),
              false);
        } catch (HubException e) {
          if (detached(e, true)) {
            published = null;
            throw new DeviceDetachedException(record.deviceId());
          }
          if (hub.equals(own)) throw e;
          // Another home hub that refuses is caught up on the next publish.
        } catch (WavvonException e) {
          if (hub.equals(own)) throw e;
          // Another home hub that is down is caught up on the next publish.
        }
      }
      try {
        client.send(
            "POST",
            path(
                record.identityId(),
                "/device-keys/"
                    + URLEncoder.encode(record.deviceId(), StandardCharsets.UTF_8)
                    + "/seen"),
            null);
      } catch (HubException e) {
        if (detached(e, false)) throw new DeviceDetachedException(record.deviceId());
        throw e;
      }
      published = record;
      return record;
    }
  }

  // ---- chains ----

  private ControlChain pinnedChain(String identityId) {
    if (!identityId.isEmpty() && identityId.equals(ownIdentity())) return ident().chain();
    List<ControlRecord> records =
        getJson("control/" + identityId, new TypeReference<List<ControlRecord>>() {});
    return records == null ? null : ControlChain.verify(identityId, records);
  }

  record ConflictPin(String pinned, String fetched) {}

  private void throwIfConflict(String identityId) {
    ConflictPin c = getJson("conflict/" + identityId, new TypeReference<ConflictPin>() {});
    if (c != null) throw new IdentityConflictException(identityId, c.pinned(), c.fetched());
  }

  /**
   * {@link #checkChain(String, List, String)} for a chain served by this client's hub.
   *
   * @param identityId the identity
   * @param records the chain as served, genesis first; null or empty for the pinned chain
   * @return the chain to trust
   */
  public ControlChain checkChain(String identityId, List<ControlRecord> records) {
    return checkChain(identityId, records, "");
  }

  /**
   * Checks a chain served for an identity against the pin and adopts it when it advances or wins a
   * fork; a first chain is pinned as served. A chain below the pin, or a losing fork, is ignored
   * ({@link DeviceEvent.ControlBehind}); two transfers throw {@link IdentityConflictException} and
   * block the identity until {@link #acceptIdentityHead(String)}. With no records it is the pinned
   * chain.
   *
   * @param identityId the identity
   * @param records the chain as served, genesis first; null or empty for the pinned chain
   * @param servedBy the hub that served it; empty for this client's hub
   * @return the chain to trust
   * @throws ControlChainException the chain does not verify
   * @throws RecipientHasNoDevicesException no records, and none pinned
   */
  public ControlChain checkChain(String identityId, List<ControlRecord> records, String servedBy) {
    String hub = servedBy == null || servedBy.isEmpty() ? ownHub() : servedBy;
    List<DeviceEvent> events = new ArrayList<>();
    try {
      synchronized (lock) {
        ControlChain pinned = pinnedChain(identityId);
        if (records == null || records.isEmpty()) {
          if (pinned == null) throw new RecipientHasNoDevicesException(identityId);
          return pinned;
        }
        ControlChain fetched = ControlChain.verify(identityId, records);
        if (pinned == null) {
          setJson("control/" + identityId, fetched.records());
          return fetched;
        }
        ControlChain.Comparison cmp;
        try {
          cmp = ControlChain.compare(pinned, fetched, hub);
        } catch (ControlRollbackException e) {
          events.add(
              new DeviceEvent.ControlBehind(
                  identityId, hub, pinned.sequence(), fetched.sequence()));
          return pinned;
        } catch (IdentityConflictException e) {
          setJson("conflict/" + identityId, new ConflictPin(e.pinnedHead(), e.fetchedHead()));
          events.add(new DeviceEvent.IdentityConflict(identityId, e.pinnedHead(), e.fetchedHead()));
          throw e;
        }
        if (cmp.verdict() == ControlChain.Verdict.SAME) return pinned;
        if (cmp.verdict() == ControlChain.Verdict.LOSES) {
          events.add(
              new DeviceEvent.ControlBehind(
                  identityId, hub, pinned.sequence(), fetched.sequence()));
          return pinned;
        }
        long start =
            cmp.verdict() == ControlChain.Verdict.REPLACED ? cmp.at() : pinned.sequence() + 1;
        boolean own = identityId.equals(ownIdentity());
        if (own) {
          ident().adoptChain(fetched.records(), hub);
          published = null;
        } else {
          setJson("control/" + identityId, fetched.records());
        }
        for (ControlRecord r : fetched.records()) {
          if (r.sequence() < start) continue;
          if (ControlKind.TRANSFER.equals(r.kind()) || ControlKind.RECOVERY.equals(r.kind())) {
            events.add(
                new DeviceEvent.IdentityChanged(
                    identityId, own, r.kind(), r.sequence(), vouchedBy(r)));
          }
        }
        return fetched;
      }
    } finally {
      for (DeviceEvent e : events) emit(e);
    }
  }

  private static String vouchedBy(ControlRecord r) {
    if (!ControlKind.RECOVERY.equals(r.kind()) || r.evidence() == null) return "";
    JsonNode h = r.evidence().path("vouch").path("hub_pubkey");
    return h.isTextual() ? h.asText() : "";
  }

  /**
   * Follows {@link WsEvent.IdentityControlChanged}: the identity's chain is read again from this
   * client's hub and checked against the pin. Other events are ignored; a hub that cannot answer
   * leaves the pin as it was.
   *
   * @param event a socket event
   */
  public void handleEvent(WsEvent event) {
    if (!(event instanceof WsEvent.IdentityControlChanged changed)) return;
    try {
      refreshChain(changed.identityId());
    } catch (WavvonException e) {
      // the pin stays as it was
    }
  }

  private ControlChain refreshChain(String identityId) {
    String body = client.hubCall(ownHub(), "GET", path(identityId, "/control"), null, false);
    List<ControlRecord> records;
    try {
      records =
          body == null
              ? List.of()
              : Json.MAPPER.readValue(body, new TypeReference<List<ControlRecord>>() {});
    } catch (JsonProcessingException | IllegalArgumentException | NullPointerException e) {
      throw new ControlChainException("the hub served a malformed control chain", e);
    }
    return checkChain(identityId, records);
  }

  /**
   * After an identity conflict, the program checked with the peer out of band and accepts the chain
   * the hub serves now: the pin is replaced and the identity unblocked.
   *
   * @param identityId the identity
   */
  public void acceptIdentityHead(String identityId) {
    store.delete("conflict/" + identityId);
    store.delete("control/" + identityId);
    refreshChain(identityId);
  }

  // ---- peers' devices ----

  record PinnedDevice(String dh, String label, String signer, String blocked) {}

  /**
   * Checks a record a peer presented inline (a voice roster) with the chain it presented beside it
   * (null: the pinned chain). The chain is checked against the pin, the record against the chain,
   * and the device against its pin: the first key seen for a device is pinned.
   *
   * @param record the device record
   * @param chain the control chain presented with it, or null
   * @return whether to use it: false when the device's key changed since it was pinned
   * @throws InvalidDeviceRecordException the record does not verify
   * @throws IdentityConflictException the identity is in conflict
   * @throws ControlChainException the chain does not verify
   * @throws RecipientHasNoDevicesException no chain presented and none pinned
   */
  public boolean checkPresented(DeviceKeyRecord record, List<ControlRecord> chain) {
    String identityId = record.identityId() == null ? "" : record.identityId();
    throwIfConflict(identityId);
    ControlChain trusted = checkChain(identityId, chain);
    if (!Wire.verifyDeviceKeyRecord(record, trusted, now())) {
      throw new InvalidDeviceRecordException(identityId);
    }
    DeviceEvent changed = null;
    try {
      synchronized (lock) {
        Map<String, PinnedDevice> pins = devicePins(identityId);
        PinnedDevice pin = pins.get(record.deviceId());
        if (pin != null) {
          if (pin.dh().equals(record.dhPubkeyHex())) return true;
          if (!record.dhPubkeyHex().equals(pin.blocked())) {
            pins.put(
                record.deviceId(),
                new PinnedDevice(pin.dh(), pin.label(), pin.signer(), record.dhPubkeyHex()));
            setJson("devs/" + identityId, pins);
            changed =
                new DeviceEvent.DeviceKeyChanged(
                    identityId, record.deviceId(), pin.label(), pin.dh(), record.dhPubkeyHex());
          }
          return false;
        }
        pins.put(
            record.deviceId(),
            new PinnedDevice(record.dhPubkeyHex(), record.label(), record.signerPubkey(), null));
        setJson("devs/" + identityId, pins);
        return true;
      }
    } finally {
      if (changed != null) emit(changed);
    }
  }

  private Map<String, PinnedDevice> devicePins(String identityId) {
    Map<String, PinnedDevice> pins =
        getJson("devs/" + identityId, new TypeReference<Map<String, PinnedDevice>>() {});
    return pins == null ? new HashMap<>() : new HashMap<>(pins);
  }

  /**
   * Records that the program checked and accepts the new key of a known device (after {@link
   * DeviceEvent.DeviceKeyChanged}).
   *
   * @param identityId the identity
   * @param deviceId the device
   */
  public void acceptDeviceKey(String identityId, String deviceId) {
    synchronized (lock) {
      Map<String, PinnedDevice> pins = devicePins(identityId);
      PinnedDevice pin = pins.get(deviceId);
      if (pin != null && pin.blocked() != null) {
        pins.put(deviceId, new PinnedDevice(pin.blocked(), pin.label(), "", null));
        setJson("devs/" + identityId, pins);
      }
    }
  }
}
