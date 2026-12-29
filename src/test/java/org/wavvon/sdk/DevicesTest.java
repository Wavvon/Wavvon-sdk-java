package org.wavvon.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;

class DevicesTest {
  /**
   * An in-process hub for the device layer: capabilities, a login that accepts anything, and the
   * identity routes, recording what was written.
   */
  static final class IdentityHub implements AutoCloseable {
    volatile String designation;
    volatile String control;
    final TestHub hub;

    IdentityHub() throws Exception {
      hub =
          new TestHub(
              req -> {
                String path = req.path();
                if (path.equals("/info")) {
                  return TestHub.Res.json(
                      "{\"public_key\":\""
                          + "cd".repeat(32)
                          + "\",\"capabilities\":[\"channels.voice\",\"voice.webrtc\","
                          + "\"voice.devicekeys\",\"identity.control\",\"dms.devices\"]}");
                }
                if (path.equals("/auth/challenge")) {
                  return TestHub.Res.json(
                      "{\"challenge\":\"" + "07".repeat(32) + "\",\"scheme\":\"tagged-v1\"}");
                }
                if (path.equals("/auth/verify")) {
                  return TestHub.Res.json("{\"token\":\"tok\",\"scope\":\"member\"}");
                }
                if (path.endsWith("/designation")) {
                  if (req.method().equals("POST")) {
                    designation = req.body();
                    return TestHub.Res.json("{\"ok\":true}");
                  }
                  return designation == null
                      ? new TestHub.Res(404, "not found")
                      : TestHub.Res.json(designation);
                }
                if (path.endsWith("/control")) {
                  if (req.method().equals("POST")) return TestHub.Res.json("{\"ok\":true}");
                  return control == null
                      ? new TestHub.Res(404, "not found")
                      : TestHub.Res.json(control);
                }
                return TestHub.Res.json("{\"ok\":true}");
              });
    }

    List<TestHub.Req> identityCalls() {
      return hub.log.stream().filter(r -> r.path().startsWith("/identity/")).toList();
    }

    @Override
    public void close() {
      hub.close();
    }
  }

  private static WavvonClient client(IdentityHub hub, Identity identity) {
    return WavvonClient.builder(hub.hub.url()).identity(identity).retry(AuthTest.FAST).build();
  }

  @Test
  void voiceRefusesABareKeyWithAClearException() throws Exception {
    try (IdentityHub hub = new IdentityHub()) {
      WavvonClient client = client(hub, Identity.fromSeed("5a".repeat(32)));
      assertThrows(NoIdentityControlException.class, () -> client.joinVoice("c"));
      assertTrue(hub.identityCalls().isEmpty());
      assertEquals("", client.devices().ownIdentity());
      assertThrows(NoIdentityControlException.class, () -> client.devices().ownRecord());
    }
  }

  @Test
  void nothingIsPublishedBeforeTheProgramNamesAHomeHub() throws Exception {
    try (IdentityHub hub = new IdentityHub()) {
      WavvonClient client = client(hub, ProgramIdentity.create("bot"));
      assertThrows(NoHomeHubException.class, () -> client.devices().ensurePublished());
      // Voice needs no home hub: its record is signed and checked, never published.
      DeviceKeyRecord record = client.devices().voiceRecord();
      assertTrue(record.identityId().equals(client.devices().ownRecord().identityId()));
      assertTrue(hub.identityCalls().stream().allMatch(r -> r.method().equals("GET")));
    }
  }

  @Test
  void homeHubsThenTheDeviceKeyArePublishedOnlyWhenAsked() throws Exception {
    try (IdentityHub hub = new IdentityHub()) {
      ProgramIdentity identity = ProgramIdentity.create("bot");
      WavvonClient client = client(hub, identity);
      String id = identity.identityId();

      HomeHubsPublished published = client.devices().publishHomeHubs(List.of(hub.hub.url() + "/"));
      assertEquals(List.of(hub.hub.url()), published.accepted());
      assertTrue(Wire.verifyHomeHubList(published.list(), identity.chain()));
      assertEquals(1, published.list().sequence());
      List<String> writes =
          hub.identityCalls().stream()
              .filter(r -> r.method().equals("POST"))
              .map(TestHub.Req::path)
              .toList();
      assertEquals(
          List.of("/identity/" + id + "/control", "/identity/" + id + "/designation"), writes);
      assertTrue(hub.identityCalls().stream().noneMatch(r -> r.path().endsWith("/device-keys")));

      assertEquals(List.of(hub.hub.url()), client.devices().homeHubs());
      DeviceKeyRecord record = client.devices().publishDeviceKey();
      List<String> puts = hub.hub.bodies("PUT", "/identity/" + id + "/device-keys");
      assertEquals(1, puts.size());
      DeviceKeyRecord sent =
          Json.MAPPER.treeToValue(
              Json.MAPPER.readTree(puts.get(0)).get("record"), DeviceKeyRecord.class);
      assertTrue(Wire.verifyDeviceKeyRecord(sent, identity.chain(), null));
      assertEquals(record.deviceId(), sent.deviceId());
      assertEquals(client.devices().ownKey().dhPubkeyHex(), sent.dhPubkeyHex());
      assertEquals(
          1,
          hub.hub.count("POST", "/identity/" + id + "/device-keys/" + record.deviceId() + "/seen"));
      // Once published, voice does not publish again.
      assertSame(record, client.devices().ensurePublished());
      assertEquals(1, hub.hub.count("PUT", "/identity/" + id + "/device-keys"));
    }
  }

  private static DeviceKeyRecord peerRecord(ProgramIdentity peer, String deviceId, String dh) {
    return Wire.buildDeviceKeyRecord(peer, peer.cert(), deviceId, dh, "peer", 1700000000);
  }

  private static String dh(int b) {
    return String.format("%02x", b).repeat(32);
  }

  @Test
  void aPresentedDeviceIsCheckedAgainstItsChainAndPinned() throws Exception {
    try (IdentityHub hub = new IdentityHub()) {
      WavvonClient client = client(hub, ProgramIdentity.create("bot"));
      ProgramIdentity peer = ProgramIdentity.create("peer");
      ProgramIdentity stranger = ProgramIdentity.create("stranger");
      List<DeviceEvent> events = new CopyOnWriteArrayList<>();
      client.devices().onChange(events::add);
      String device = "0a".repeat(16);
      Devices d = client.devices();

      assertTrue(d.checkPresented(peerRecord(peer, device, dh(1)), peer.chain().records()));
      // Pinned: the chain may now be left out.
      assertTrue(d.checkPresented(peerRecord(peer, device, dh(1)), null));
      // Another key for the same device is refused until accepted.
      assertFalse(d.checkPresented(peerRecord(peer, device, dh(2)), peer.chain().records()));
      assertEquals(1, events.size());
      DeviceEvent.DeviceKeyChanged changed =
          assertInstanceOf(DeviceEvent.DeviceKeyChanged.class, events.get(0));
      assertEquals(List.of(dh(1), dh(2)), List.of(changed.pinned(), changed.presented()));
      d.acceptDeviceKey(peer.identityId(), device);
      assertTrue(d.checkPresented(peerRecord(peer, device, dh(2)), null));

      // A record its chain does not certify, and a chain that is not the identity's.
      DeviceKeyRecord s = peerRecord(stranger, device, dh(3));
      DeviceKeyRecord forged =
          new DeviceKeyRecord(
              peer.identityId(),
              s.deviceId(),
              s.signerPubkey(),
              s.dhPubkeyHex(),
              s.label(),
              s.issuedAt(),
              s.signerCert(),
              s.signature());
      assertThrows(
          InvalidDeviceRecordException.class,
          () -> d.checkPresented(forged, peer.chain().records()));
      assertThrows(
          ControlChainException.class,
          () -> d.checkPresented(peerRecord(peer, device, dh(2)), stranger.chain().records()));
      // Nothing presented and nothing pinned.
      assertThrows(
          RecipientHasNoDevicesException.class,
          () -> d.checkPresented(peerRecord(stranger, device, dh(4)), null));
    }
  }

  @Test
  void aChainBelowThePinIsIgnoredAndAnAdvanceIsAnnounced() throws Exception {
    List<ControlChain> chains = ControlConformanceTest.chains();
    try (IdentityHub hub = new IdentityHub()) {
      WavvonClient client = client(hub, ProgramIdentity.create("bot"));
      List<DeviceEvent> events = new CopyOnWriteArrayList<>();
      client.devices().onChange(events::add);
      String id = chains.get(0).identityId();
      Devices d = client.devices();

      d.checkChain(id, chains.get(0).records());
      ControlChain adopted = d.checkChain(id, chains.get(2).records());
      assertEquals(2, adopted.sequence());
      List<DeviceEvent.IdentityChanged> changes =
          events.stream()
              .filter(DeviceEvent.IdentityChanged.class::isInstance)
              .map(DeviceEvent.IdentityChanged.class::cast)
              .toList();
      assertEquals(
          List.of(ControlKind.TRANSFER, ControlKind.RECOVERY),
          changes.stream().map(DeviceEvent.IdentityChanged::kind).toList());
      assertNotEquals("", changes.get(1).vouchedBy());

      events.clear();
      ControlChain kept = d.checkChain(id, chains.get(1).records(), "https://behind.example");
      assertEquals(adopted.headHash(), kept.headHash());
      assertEquals(1, events.size());
      DeviceEvent.ControlBehind behind =
          assertInstanceOf(DeviceEvent.ControlBehind.class, events.get(0));
      assertEquals(2, behind.pinnedSequence());
      assertEquals(1, behind.servedSequence());
      assertEquals("https://behind.example", behind.hubUrl());

      // identity_control_changed reads the chain again from the hub; a rollback changes nothing.
      hub.control = Json.string(chains.get(1).records());
      d.handleEvent(new WsEvent.IdentityControlChanged(id, 1));
      assertEquals(adopted.headHash(), d.checkChain(id, null).headHash());
    }
  }

  @Test
  void identityFramesAreTyped() {
    WsEvent.IdentityControlChanged changed =
        assertInstanceOf(
            WsEvent.IdentityControlChanged.class,
            WsEvent.parse(
                "{\"type\":\"identity_control_changed\",\"identity_id\":\"id\",\"sequence\":3}"));
    assertEquals("id", changed.identityId());
    assertEquals(3, changed.sequence());
    WsEvent.IdentityRecoveryRequested recovery =
        assertInstanceOf(
            WsEvent.IdentityRecoveryRequested.class,
            WsEvent.parse(
                "{\"type\":\"identity_recovery_requested\",\"identity_id\":\"id\",\"request_id\":"
                    + "\"r\",\"request_hash\":\"h\",\"running_hub\":\"k\",\"device_label\":"
                    + "\"laptop\",\"opened_at\":5,\"wait_ends_at\":null}"));
    assertEquals(null, recovery.waitEndsAt());
    assertEquals("laptop", recovery.deviceLabel());
    WsEvent.RecoveryApprovalRequested approval =
        assertInstanceOf(
            WsEvent.RecoveryApprovalRequested.class,
            WsEvent.parse(
                "{\"type\":\"recovery_approval_requested\",\"friend_id\":\"f\",\"identity_id\":"
                    + "\"id\",\"request_id\":\"r\",\"request_hash\":\"h\",\"factor_id\":\"x\","
                    + "\"salt\":\"00\",\"running_hub_url\":\"https://a\",\"device_label\":\"d\","
                    + "\"opened_at\":9}"));
    assertEquals("https://a", approval.runningHubUrl());
    assertInstanceOf(
        WsEvent.Unknown.class,
        WsEvent.parse(
            "{\"type\":\"identity_control_changed\",\"identity_id\":\"id\",\"sequence\":\"three\"}"));
  }

  @Test
  void aProgramIdentitySignsInWithItsCertAndChainAndNoPrivateKey() throws Exception {
    AuthTest.FakeHub f = new AuthTest.FakeHub("tagged-v2", 0, 0);
    try (f.hub) {
      ProgramIdentity identity = ProgramIdentity.create("bot");
      Session session =
          Auth.authenticate(
              java.net.http.HttpClient.newHttpClient(),
              f.hub.url(),
              identity,
              null,
              null,
              AuthTest.FAST);
      JsonNode verify = f.verifies.get(0);
      assertEquals(identity.publicKey(), verify.get("public_key").asText());
      assertEquals(identity.publicKey(), verify.at("/subkey_cert/subkey_pubkey").asText());
      assertEquals(1, verify.get("control_chain").size());
      assertEquals(identity.identityId(), verify.at("/control_chain/0/identity_id").asText());
      assertEquals("tok", session.token());
      JsonNode keys = Json.MAPPER.readTree(identity.keyFileJson());
      for (String secret : List.of("subkey_seed_hex", "controller_seed_hex")) {
        String hex = keys.get(secret).asText();
        f.hub.log.forEach(r -> assertFalse(r.body().toLowerCase().contains(hex)));
      }
    }
  }

  @Test
  void aBareKeyPresentsNoCertAndNoChain() throws Exception {
    AuthTest.FakeHub f = new AuthTest.FakeHub("tagged-v1", 0, 0);
    try (f.hub) {
      f.login(null);
      assertFalse(f.verifies.get(0).has("subkey_cert"));
      assertFalse(f.verifies.get(0).has("control_chain"));
    }
  }
}
