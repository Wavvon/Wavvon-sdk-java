package org.wavvon.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.wavvon.sdk.generated.api.ChannelsApi;

class ClientTest {
  static final String SEED = "02".repeat(32);
  static final RetryOptions FAST =
      RetryOptions.DEFAULTS.withDelays(Duration.ofMillis(1), Duration.ofMillis(1));

  /** A hub with a token that can be revoked mid-run and a flaky /channels. */
  static final class FakeHub {
    final AtomicInteger tokens = new AtomicInteger();
    final AtomicReference<String> valid = new AtomicReference<>("");
    final AtomicInteger flaky = new AtomicInteger();
    final AtomicBoolean registered = new AtomicBoolean();
    final TestHub hub;

    FakeHub(String capabilities) throws Exception {
      hub =
          new TestHub(
              req -> {
                switch (req.path()) {
                  case "/info":
                    return TestHub.Res.json(
                        "{\"public_key\":\"aa\",\"capabilities\":[" + capabilities + "]}");
                  case "/auth/challenge":
                    return TestHub.Res.json(
                        "{\"challenge\":\"" + "00".repeat(32) + "\",\"scheme\":\"tagged-v2\"}");
                  case "/auth/verify":
                    valid.set("t" + tokens.incrementAndGet());
                    return TestHub.Res.json(
                        "{\"token\":\"" + valid.get() + "\",\"canonical_pubkey\":\"me\"}");
                  default:
                    break;
                }
                if (!("Bearer " + valid.get()).equals(req.headers().getFirst("Authorization"))) {
                  return new TestHub.Res(401, "expired");
                }
                if (req.path().equals("/channels") && flaky.getAndDecrement() > 0) {
                  return new TestHub.Res(429, null);
                }
                if (req.path().equals("/me/app")) {
                  if (!registered.get()) return new TestHub.Res(404, "no app");
                  return TestHub.Res.json(
                      "{\"pubkey\":\"me\",\"name\":\"Echo\",\"commands\":[],"
                          + "\"needs\":[{\"permission\":\"messages.manage\",\"channel_id\":\"c1\","
                          + "\"channel_name\":\"general\",\"held\":false}]}");
                }
                if (req.path().equals("/me/app/profile")) registered.set(true);
                if (req.path().startsWith("/me/app/")) return new TestHub.Res(200, null);
                return TestHub.Res.json("[{\"id\":\"c1\",\"name\":\"general\"}]");
              });
    }

    WavvonClient client(RetryOptions retry) {
      return WavvonClient.builder(hub.url()).seed(SEED).retry(retry).build();
    }
  }

  @Test
  void addsTheBearerReauthenticatesOnceOn401AndRetriesTheCall() throws Exception {
    FakeHub f = new FakeHub("");
    try (f.hub) {
      WavvonClient client = f.client(FAST);
      List<WavvonClient.SessionState> states = new CopyOnWriteArrayList<>();
      client.onStateChange(states::add);
      ChannelsApi channels = new ChannelsApi(client.api());
      assertEquals("general", channels.listChannels().get(0).getName());
      f.valid.set("revoked");
      assertEquals(1, channels.listChannels().size());
      assertEquals(2, f.hub.count("POST", "/auth/verify"));
      assertEquals(
          List.of(
              WavvonClient.SessionState.AUTHENTICATING,
              WavvonClient.SessionState.READY,
              WavvonClient.SessionState.AUTHENTICATING,
              WavvonClient.SessionState.READY),
          states);
      assertEquals("me", client.canonicalPubkey());
    }
  }

  @Test
  void retries429AndFailsLoudlyOnceTheBudgetIsSpent() throws Exception {
    FakeHub f = new FakeHub("");
    try (f.hub) {
      WavvonClient client = f.client(FAST.withMaxAttempts(3));
      f.flaky.set(2);
      assertEquals("c1", client.send("GET", "/channels", null).get(0).get("id").asText());
      f.flaky.set(10);
      assertThrows(HubUnavailableException.class, () -> client.send("GET", "/channels", null));
      assertThrows(
          HubUnavailableException.class, () -> new ChannelsApi(client.api()).listChannels());
    }
  }

  @Test
  void retriesNonIdempotentRequestsOn429Only() throws Exception {
    AtomicInteger postServerErrors = new AtomicInteger();
    AtomicInteger patchServerErrors = new AtomicInteger();
    AtomicInteger postBusy = new AtomicInteger();
    AtomicInteger getServerErrors = new AtomicInteger();
    try (TestHub hub =
        new TestHub(
            req ->
                switch (req.path()) {
                  case "/auth/challenge" ->
                      TestHub.Res.json(
                          "{\"challenge\":\"" + "00".repeat(32) + "\",\"scheme\":\"tagged-v1\"}");
                  case "/auth/verify" -> TestHub.Res.json("{\"token\":\"t\"}");
                  case "/post-5xx" -> {
                    postServerErrors.incrementAndGet();
                    yield new TestHub.Res(503, "busy");
                  }
                  case "/patch-5xx" -> {
                    patchServerErrors.incrementAndGet();
                    yield new TestHub.Res(500, "boom");
                  }
                  case "/post-429" ->
                      postBusy.getAndDecrement() > 0
                          ? new TestHub.Res(429, null)
                          : TestHub.Res.json("{\"ok\":true}");
                  case "/get-5xx" ->
                      getServerErrors.getAndDecrement() > 0
                          ? new TestHub.Res(503, "busy")
                          : TestHub.Res.json("{\"ok\":true}");
                  default -> new TestHub.Res(404, "no");
                })) {
      WavvonClient client =
          WavvonClient.builder(hub.url()).seed(SEED).retry(FAST.withMaxAttempts(3)).build();
      HubUnavailableException post =
          assertThrows(
              HubUnavailableException.class, () -> client.send("POST", "/post-5xx", Map.of("x", 1)));
      assertEquals(503, post.lastStatus());
      assertEquals(1, postServerErrors.get());
      HubUnavailableException patch =
          assertThrows(
              HubUnavailableException.class,
              () -> client.send("PATCH", "/patch-5xx", Map.of("x", 1)));
      assertEquals(500, patch.lastStatus());
      assertEquals(1, patchServerErrors.get());
      postBusy.set(2);
      assertTrue(client.send("POST", "/post-429", Map.of("x", 1)).get("ok").asBoolean());
      getServerErrors.set(1);
      assertTrue(client.send("GET", "/get-5xx", null).get("ok").asBoolean());
      assertEquals(1, hub.count("POST", "/post-5xx"));
      assertEquals(1, hub.count("PATCH", "/patch-5xx"));
      assertEquals(3, hub.count("POST", "/post-429"));
      assertEquals(2, hub.count("GET", "/get-5xx"));
    }
  }

  @Test
  void gatesAppRegistrationOnTheAppsRegisterCapability() throws Exception {
    FakeHub without = new FakeHub("");
    try (without.hub) {
      assertThrows(
          UnsupportedByHubException.class, () -> without.client(FAST).setAppCommands(List.of()));
      assertEquals(0, without.hub.count("PUT", "/me/app/commands"));
    }
    FakeHub with = new FakeHub("\"apps.register\"");
    try (with.hub) {
      with.client(FAST).setAppCommands(List.of(AppCommand.of("echo", "Echo")));
      assertEquals(1, with.hub.count("PUT", "/me/app/commands"));
      String body =
          with.hub.log.stream()
              .filter(r -> r.path().equals("/me/app/commands"))
              .findFirst()
              .orElseThrow()
              .body();
      assertEquals("{\"commands\":[{\"name\":\"echo\",\"description\":\"Echo\"}]}", body);
    }
  }

  @Test
  void declaresNeedsOnlyToAHubThatAdvertisesAppsNeeds() throws Exception {
    List<AppNeed> needs = List.of(AppNeed.of("messages.send"), AppNeed.in("messages.manage", "c1"));
    FakeHub with = new FakeHub("\"apps.register\",\"apps.needs\"");
    try (with.hub) {
      WavvonClient client = with.client(FAST);
      assertTrue(client.appRegistration().isEmpty());
      client.setAppProfile(AppProfile.named("Echo").withNeeds(needs));
      client.setAppProfile(AppProfile.named("Echo"));
      client.setAppProfile(AppProfile.named("Echo").withNeeds(List.of()));
      assertEquals(
          List.of(
              "{\"name\":\"Echo\",\"needs\":[{\"permission\":\"messages.send\"},"
                  + "{\"permission\":\"messages.manage\",\"channel_id\":\"c1\"}]}",
              "{\"name\":\"Echo\"}",
              "{\"name\":\"Echo\",\"needs\":[]}"),
          with.hub.bodies("PUT", "/me/app/profile"));
      assertEquals(
          List.of(new AppNeedStatus("messages.manage", "c1", "general", false)),
          client.appRegistration().orElseThrow().needs());
    }
    FakeHub old = new FakeHub("\"apps.register\"");
    try (old.hub) {
      old.client(FAST).setAppProfile(AppProfile.named("Echo").withNeeds(needs));
      assertEquals(List.of("{\"name\":\"Echo\"}"), old.hub.bodies("PUT", "/me/app/profile"));
    }
    FakeHub none = new FakeHub("");
    try (none.hub) {
      assertThrows(UnsupportedByHubException.class, () -> none.client(FAST).appRegistration());
      assertEquals(0, none.hub.count("GET", "/me/app"));
    }
  }

  @Test
  void pollingPagesBySeqAndReportsACursorOutsideTheWindow() throws Exception {
    try (TestHub hub =
        new TestHub(
            req ->
                switch (req.path()) {
                  case "/auth/challenge" ->
                      TestHub.Res.json(
                          "{\"challenge\":\"" + "00".repeat(32) + "\",\"scheme\":\"tagged-v1\"}");
                  case "/auth/verify" -> TestHub.Res.json("{\"token\":\"t\"}");
                  default ->
                      "cursor=1".equals(req.query())
                          ? new TestHub.Res(
                              410,
                              "{\"type\":\"replay_unavailable\",\"earliest_seq\":40,\"earliest_at\":9}")
                          : TestHub.Res.json(
                              "[{\"type\":\"hub_event\",\"seq\":42,\"event\":\"member.joined\","
                                  + "\"hub_url\":\"h\",\"at\":1,\"payload\":{\"pubkey\":\"p\"},"
                                  + "\"replayed\":true}]");
                })) {
      WavvonClient client = WavvonClient.builder(hub.url()).seed(SEED).build();
      List<WsEvent.HubEvent> events = client.pollEvents(41L, null);
      assertEquals(42, events.get(0).seq());
      assertEquals("p", events.get(0).payload().get("pubkey").asText());
      assertTrue(hub.log.stream().anyMatch(r -> "cursor=41".equals(r.query())));
      ReplayUnavailableException gone =
          assertThrows(ReplayUnavailableException.class, () -> client.pollEvents(1L, null));
      assertEquals(40, gone.earliestSeq());
    }
  }
}
