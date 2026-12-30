package org.wavvon.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.wavvon.sdk.ConformanceTest.hex;
import static org.wavvon.sdk.ConformanceTest.vector;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The control chain, recovery, WebAuthn and identity-record vectors of Wavvon-server's
 * wire-vectors.json (identity-control.md, identity-recovery-flow.md, multi-device-dms.md): signing
 * bytes, signatures and record hashes, a whole genesis -> transfer -> recovery chain verified with
 * its evidence, and the chain rules (era, rollback, fork).
 */
class ControlConformanceTest {
  @BeforeAll
  static void load() throws Exception {
    ConformanceTest.load();
  }

  private static String s(JsonNode v, String path) {
    return v.at("/" + path.replace('.', '/')).asText();
  }

  private static long u(JsonNode v, String path) {
    return v.at("/" + path.replace('.', '/')).asLong();
  }

  private static List<String> strings(JsonNode a) {
    List<String> out = new ArrayList<>();
    if (a != null) for (JsonNode x : a) out.add(x.asText());
    return out;
  }

  private static <T> T as(JsonNode n, Class<T> type) throws Exception {
    return Json.MAPPER.treeToValue(n, type);
  }

  private static void signCheck(JsonNode v, byte[] signing) {
    assertEquals(hex(v, "signing_bytes"), Bytes.toHex(signing));
    Identity signer = Identity.fromSeed(s(v, "inputs.signer_seed"));
    assertEquals(hex(v, "signature"), Bytes.toHex(signer.sign(signing)));
  }

  private static String idleHash() {
    JsonNode v = vector("device_idle");
    JsonNode i = v.get("inputs");
    byte[] bytes =
        Wire.tag("wavvon/device-idle/v2")
            .str(s(i, "identity_id"))
            .u64(u(i, "control_seq"))
            .str(s(i, "device_id"))
            .u32(u(i, "max_idle_days"))
            .u64(u(i, "sequence"))
            .u64(u(i, "issued_at"))
            .bytes();
    return Wire.signedRecordHash(bytes, s(v, "signature"));
  }

  static HomeHubList homeHubs() {
    JsonNode v = vector("home_hub_list");
    JsonNode i = v.get("inputs");
    return new HomeHubList(
        s(i, "identity_id"),
        u(i, "control_seq"),
        strings(i.get("hubs")),
        u(i, "issued_at"),
        u(i, "sequence"),
        s(v, "signature"));
  }

  static SubkeyCert cert() {
    JsonNode v = vector("subkey_cert");
    JsonNode i = v.get("inputs");
    assertTrue(i.get("not_after").isNull());
    return new SubkeyCert(
        s(i, "identity_id"),
        u(i, "control_seq"),
        s(i, "subkey_pubkey"),
        s(i, "device_label"),
        u(i, "issued_at"),
        null,
        strings(i.get("fallback_hubs")),
        s(v, "signature"));
  }

  private static ObjectNode policy() {
    JsonNode v = vector("recovery_policy");
    JsonNode i = v.get("inputs");
    ArrayNode factors = Json.MAPPER.createArrayNode();
    for (JsonNode x : i.get("factors")) {
      ArrayNode data = Json.MAPPER.createArrayNode();
      for (String d : strings(x.get("public_data"))) data.add(d);
      for (JsonNode pk : x.path("passkeys")) {
        data.add(
            new WebAuthn.Credential(
                    s(pk, "hub_pubkey"),
                    s(pk, "rp_id"),
                    s(pk, "credential_id"),
                    pk.get("alg").asInt(),
                    s(pk, "public_key"))
                .datum());
      }
      ObjectNode f = Json.MAPPER.createObjectNode();
      f.put("factor_id", s(x, "factor_id"));
      f.put("kind", s(x, "kind"));
      f.set("public_data", data);
      factors.add(f);
    }
    ObjectNode p = Json.MAPPER.createObjectNode();
    p.put("identity_id", s(i, "identity_id"));
    p.put("control_seq", u(i, "control_seq"));
    p.put("sequence", u(i, "sequence"));
    p.put("threshold", u(i, "threshold"));
    p.put("wait_seconds", u(i, "wait_seconds"));
    p.set("home_hubs", i.get("home_hubs").deepCopy());
    p.set("factors", factors);
    p.put("issued_at", u(i, "issued_at"));
    p.put("signature", s(v, "signature"));
    return p;
  }

  private static ObjectNode request() throws Exception {
    JsonNode v = vector("recovery_request");
    JsonNode i = v.get("inputs");
    ObjectNode r = Json.MAPPER.createObjectNode();
    r.put("identity_id", s(i, "identity_id"));
    r.put("request_id", s(i, "request_id"));
    r.put("running_hub", s(i, "running_hub"));
    r.put("based_on_seq", u(i, "based_on_seq"));
    r.put("policy_hash", RecoveryEvidence.policyHash(as(policy(), RecoveryEvidence.Policy.class)));
    r.put("home_hubs_hash", Wire.homeHubListHash(homeHubs()));
    r.put("new_controller", s(i, "new_controller"));
    r.put("new_subkey", s(i, "new_subkey"));
    r.put("device_label", s(i, "device_label"));
    r.put("opened_at", u(i, "opened_at"));
    r.put("signature", s(v, "signature"));
    return r;
  }

  private static ObjectNode attestation(String requestHash) {
    JsonNode v = vector("factor_attestation");
    JsonNode i = v.get("inputs");
    ObjectNode a = Json.MAPPER.createObjectNode();
    a.put("identity_id", s(i, "identity_id"));
    a.put("request_hash", requestHash);
    a.put("factor_id", s(i, "factor_id"));
    a.put("kind", s(i, "kind"));
    a.put("hub_pubkey", s(i, "hub_pubkey"));
    a.put("attested_at", u(i, "attested_at"));
    a.put("signature", s(v, "signature"));
    return a;
  }

  private static ObjectNode vouch(String requestHash) {
    JsonNode v = vector("recovery_vouch");
    JsonNode i = v.get("inputs");
    ObjectNode o = Json.MAPPER.createObjectNode();
    o.put("hub_pubkey", s(i, "hub_pubkey"));
    o.put("request_hash", requestHash);
    o.set("factor_ids", i.get("factor_ids").deepCopy());
    o.put("opened_at", u(i, "opened_at"));
    o.put("vouched_at", u(i, "vouched_at"));
    o.put("signature", s(v, "signature"));
    return o;
  }

  private static ObjectNode evidence() throws Exception {
    ObjectNode request = request();
    String rh = RecoveryEvidence.requestHash(as(request, RecoveryEvidence.Request.class));
    JsonNode phrase = vector("recovery_phrase");
    ObjectNode e = Json.MAPPER.createObjectNode();
    e.set("request", request);
    e.set("policy", policy());
    ArrayNode proofs = e.putArray("proofs");
    proofs
        .addObject()
        .put("kind", "phrase")
        .put("factor_id", s(phrase, "inputs.factor_id"))
        .put("signature", s(phrase, "proof_signature"));
    proofs.addObject().put("kind", "totp").set("attestation", attestation(rh));
    e.set("vouch", vouch(rh));
    return e;
  }

  private static ControlRecord record(String name) throws Exception {
    JsonNode v = vector(name);
    JsonNode i = v.get("inputs");
    List<String> carried = new ArrayList<>();
    for (String n : strings(i.get("carried_record_vectors"))) {
      carried.add(
          switch (n) {
            case "device_idle" -> idleHash();
            case "home_hub_list" -> Wire.homeHubListHash(homeHubs());
            case "recovery_policy" ->
                RecoveryEvidence.policyHash(as(policy(), RecoveryEvidence.Policy.class));
            default -> throw new IllegalStateException("carried record vector " + n);
          });
    }
    boolean recovery = ControlKind.RECOVERY.equals(s(i, "kind"));
    return new ControlRecord(
        s(i, "identity_id"),
        u(i, "sequence"),
        i.hasNonNull("prev") ? hex(vector(s(i, "prev")), "record_hash") : "",
        s(i, "kind"),
        s(i, "controller_pubkey"),
        s(i, "controller_subkey"),
        strings(i.get("carried_subkeys")),
        carried,
        u(i, "issued_at"),
        recovery ? hex(v, "evidence_hash") : "",
        hex(v, "signature"),
        recovery ? evidence() : null);
  }

  /** The vector chain at each length: genesis; + transfer; + recovery. */
  static List<ControlChain> chains() throws Exception {
    List<ControlRecord> records =
        List.of(record("control_genesis"), record("control_transfer"), record("control_recovery"));
    List<ControlChain> out = new ArrayList<>();
    for (int n = 1; n <= 3; n++) {
      out.add(ControlChain.verify(records.get(0).identityId(), records.subList(0, n)));
    }
    return out;
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "control_genesis",
        "control_transfer",
        "control_transfer_fork",
        "control_recovery"
      })
  void controlRecordSigningBytesSignatureAndHash(String name) throws Exception {
    JsonNode v = vector(name);
    ControlRecord r = record(name);
    signCheck(v, ControlChain.signingBytes(r));
    assertEquals(hex(v, "record_hash"), ControlChain.recordHash(r));
    if (ControlKind.RECOVERY.equals(r.kind())) {
      assertEquals(hex(v, "evidence_hash"), RecoveryEvidence.parse(r.evidence()).hash());
    }
  }

  @ParameterizedTest
  @ValueSource(strings = {"controller_pubkey", "genesis_pubkey", "new_key_pubkey"})
  void publicKeysOfTheSeeds(String name) {
    JsonNode v = vector(name);
    assertEquals(hex(v, "public_key"), Identity.fromSeed(s(v, "inputs.seed")).publicKey());
  }

  @Test
  void recoveryPolicySigningBytesHashAndRules() throws Exception {
    JsonNode v = vector("recovery_policy");
    RecoveryEvidence.Policy p = as(policy(), RecoveryEvidence.Policy.class);
    signCheck(v, RecoveryEvidence.policySigningBytes(p));
    assertEquals(hex(v, "record_hash"), RecoveryEvidence.policyHash(p));
    RecoveryEvidence.validatePolicy(p);
    RecoveryEvidence.Policy reordered =
        new RecoveryEvidence.Policy(
            p.identityId(),
            p.controlSeq(),
            p.sequence(),
            p.threshold(),
            p.waitSeconds(),
            p.homeHubs(),
            List.of(p.factors().get(2), p.factors().get(0), p.factors().get(1)),
            p.issuedAt(),
            p.signature());
    assertEquals(
        hex(v, "signing_bytes"), Bytes.toHex(RecoveryEvidence.policySigningBytes(reordered)));
  }

  @Test
  void recoveryPolicyRules() throws Exception {
    JsonNode cases = vector("recovery_policy_rules").get("cases");
    assertTrue(cases.size() > 0);
    for (JsonNode c : cases) {
      ObjectNode json = policy();
      json.set("threshold", c.get("threshold"));
      json.set("factors", c.get("factors"));
      RecoveryEvidence.Policy p = as(json, RecoveryEvidence.Policy.class);
      if (c.get("valid").asBoolean()) {
        RecoveryEvidence.validatePolicy(p);
      } else {
        assertThrows(
            ControlChainException.class,
            () -> RecoveryEvidence.validatePolicy(p),
            c.get("name").asText());
      }
    }
  }

  @Test
  void recoveryRequestSigningBytesHashAndChallenge() throws Exception {
    JsonNode v = vector("recovery_request");
    RecoveryEvidence.Request r = as(request(), RecoveryEvidence.Request.class);
    signCheck(v, RecoveryEvidence.requestSigningBytes(r));
    assertEquals(hex(v, "request_hash"), RecoveryEvidence.requestHash(r));
    assertEquals(hex(v, "webauthn_challenge"), Bytes.toHex(RecoveryEvidence.webAuthnChallenge(r)));
  }

  @Test
  void recoveryProofsSigningBytes() throws Exception {
    String rh = hex(vector("recovery_request"), "request_hash");
    signCheck(
        vector("factor_attestation"),
        RecoveryEvidence.attestationSigningBytes(
            as(attestation(rh), RecoveryEvidence.Attestation.class)));
    signCheck(
        vector("recovery_vouch"),
        RecoveryEvidence.vouchSigningBytes(as(vouch(rh), RecoveryEvidence.Vouch.class)));
    JsonNode phrase = vector("recovery_phrase");
    byte[] signing = RecoveryEvidence.phraseProofSigningBytes(rh, s(phrase, "inputs.factor_id"));
    assertEquals(hex(phrase, "proof_signing_bytes"), Bytes.toHex(signing));
    assertTrue(
        Wire.verifyHex(hex(phrase, "ed_public_key"), signing, hex(phrase, "proof_signature")));
    JsonNode g = vector("guardian_approval");
    JsonNode i = g.get("inputs");
    signCheck(
        g,
        RecoveryEvidence.approvalSigningBytes(
            s(i, "identity_id"), rh, s(i, "factor_id"), s(i, "salt"), u(i, "approved_at")));
    assertEquals(
        hex(g, "commitment"), RecoveryEvidence.friendCommitment(s(i, "salt"), s(i, "friend_id")));
  }

  @ParameterizedTest
  @ValueSource(strings = {"webauthn_es256", "webauthn_rs256", "webauthn_eddsa"})
  void webAuthnAssertionVerifiesAndRefusesTampering(String name) {
    JsonNode i = vector(name).get("inputs");
    WebAuthn.Credential cred =
        new WebAuthn.Credential(
            "", s(i, "rp_id"), s(i, "credential_id"), i.get("alg").asInt(), s(i, "public_key"));
    byte[] challenge = Bytes.fromHex(s(i, "challenge"));
    RecoveryEvidence.Assertion a =
        new RecoveryEvidence.Assertion(
            s(i, "credential_id"),
            s(i, "authenticator_data"),
            s(i, "client_data_json"),
            s(i, "signature"));
    WebAuthn.verifyAssertion(cred, challenge, a);
    byte[] other = challenge.clone();
    other[0] ^= 1;
    assertThrows(ControlChainException.class, () -> WebAuthn.verifyAssertion(cred, other, a));
    WebAuthn.Credential elsewhere =
        new WebAuthn.Credential(
            "", "hub-b.example", cred.credentialIdHex(), cred.alg(), cred.publicKeyHex());
    assertThrows(
        ControlChainException.class, () -> WebAuthn.verifyAssertion(elsewhere, challenge, a));
    byte[] sig = Bytes.fromHex(a.signatureHex());
    sig[sig.length - 1] ^= 1;
    RecoveryEvidence.Assertion forged =
        new RecoveryEvidence.Assertion(
            a.credentialIdHex(), a.authenticatorDataHex(), a.clientDataJson(), Bytes.toHex(sig));
    assertThrows(
        ControlChainException.class, () -> WebAuthn.verifyAssertion(cred, challenge, forged));
  }

  @Test
  void chainVerifiesWithItsEvidenceAndRefusesRollbackAndTampering() throws Exception {
    List<ControlChain> chains = chains();
    ControlChain full = chains.get(2);
    JsonNode rec = vector("control_recovery");
    assertEquals(2, full.sequence());
    assertEquals(hex(rec, "record_hash"), full.headHash());
    assertEquals(2, full.lastRecovery());
    assertEquals(s(rec, "inputs.controller_subkey"), full.masterSubkey());

    assertEquals(
        ControlChain.Verdict.ADVANCES, ControlChain.compare(chains.get(0), full, "").verdict());
    ControlRollbackException e =
        assertThrows(
            ControlRollbackException.class,
            () -> ControlChain.compare(full, chains.get(1), "https://behind.example"));
    assertEquals(List.of(2L, 1L), List.of(e.pinnedSequence(), e.servedSequence()));

    // Tampered evidence: the record still names the vector's hash.
    ObjectNode ev = evidence();
    ((ObjectNode) ev.get("vouch")).put("vouched_at", ev.at("/vouch/vouched_at").asLong() - 1);
    List<ControlRecord> tampered = new ArrayList<>(full.records());
    tampered.set(2, tampered.get(2).withEvidence(ev));
    assertThrows(
        ControlChainException.class, () -> ControlChain.verify(full.identityId(), tampered));
    // A recovery without its evidence.
    List<ControlRecord> bare = new ArrayList<>(full.records());
    bare.set(2, bare.get(2).withEvidence(null));
    assertThrows(ControlChainException.class, () -> ControlChain.verify(full.identityId(), bare));
    // Another identity.
    assertThrows(
        ControlChainException.class, () -> ControlChain.verify("ab".repeat(32), full.records()));

    // Round trip through JSON, as the hubs serve it.
    String json = Json.string(full.records());
    List<ControlRecord> back =
        Json.MAPPER.readValue(json, new TypeReference<List<ControlRecord>>() {});
    assertEquals(full.headHash(), ControlChain.verify(full.identityId(), back).headHash());
  }

  @Test
  void twoTransfersOffOneHeadAreAConflict() throws Exception {
    List<ControlChain> chains = chains();
    ControlRecord genesis = chains.get(1).records().get(0);
    Identity controller = Identity.fromSeed(s(vector("controller_pubkey"), "inputs.seed"));
    String subkey3 = s(vector("control_recovery"), "inputs.controller_subkey");
    ControlRecord other =
        new ControlRecord(
            genesis.identityId(),
            1,
            ControlChain.recordHash(genesis),
            ControlKind.TRANSFER,
            hex(vector("new_key_pubkey"), "public_key"),
            subkey3,
            List.of(subkey3, genesis.controllerSubkey()),
            List.of(),
            1700001001,
            "",
            "",
            null);
    other = other.withSignature(Bytes.toHex(controller.sign(ControlChain.signingBytes(other))));
    ControlChain forked = ControlChain.verify(genesis.identityId(), List.of(genesis, other));
    assertThrows(
        IdentityConflictException.class, () -> ControlChain.compare(chains.get(1), forked, ""));
    assertEquals(
        ControlChain.ForkOutcome.CONFLICT,
        ControlChain.forkWinner(chains.get(1).records().get(1), other));
  }

  @Test
  void aRecoveryWinsOverATransferWithALowerHash() throws Exception {
    List<ControlChain> chains = chains();
    ControlChain full = chains.get(2);
    ControlRecord fork = record("control_transfer_fork");
    assertTrue(ControlChain.recordHash(fork).compareTo(full.headHash()) < 0);
    assertEquals("control_recovery", s(vector("control_transfer_fork"), "winner"));
    assertEquals(ControlChain.ForkOutcome.KEEP_FIRST, ControlChain.forkWinner(full.head(), fork));
    assertEquals(ControlChain.ForkOutcome.KEEP_SECOND, ControlChain.forkWinner(fork, full.head()));
    List<ControlRecord> records = new ArrayList<>(chains.get(1).records());
    records.add(fork);
    ControlChain transferred = ControlChain.verify(full.identityId(), records);
    assertEquals(
        ControlChain.Verdict.REPLACED, ControlChain.compare(transferred, full, "").verdict());
    assertEquals(ControlChain.Verdict.LOSES, ControlChain.compare(full, transferred, "").verdict());
  }

  private static ControlRecord resigned(
      ControlRecord r, String prevHash, List<String> carried, String key) throws Exception {
    ControlRecord out =
        new ControlRecord(
            r.identityId(),
            r.sequence(),
            prevHash,
            r.kind(),
            r.controllerPubkey(),
            r.controllerSubkey(),
            r.carriedSubkeys(),
            carried,
            r.issuedAt(),
            r.evidenceHash(),
            "",
            r.evidence());
    Identity signer = Identity.fromSeed(s(vector(key), "inputs.seed"));
    return out.withSignature(Bytes.toHex(signer.sign(ControlChain.signingBytes(out))));
  }

  @Test
  void aRecoveryNeedsAPolicyTheChainCarries() throws Exception {
    List<ControlRecord> records = chains().get(2).records();
    ControlRecord bare =
        resigned(records.get(1), records.get(1).prevHash(), List.of(), "controller_pubkey");
    ControlRecord recovery =
        resigned(
            records.get(2),
            ControlChain.recordHash(bare),
            records.get(2).carriedRecords(),
            "new_key_pubkey");
    ControlChainException e =
        assertThrows(
            ControlChainException.class,
            () -> ControlChain.verify(bare.identityId(), List.of(records.get(0), bare, recovery)));
    assertTrue(e.getMessage().contains("does not carry that policy"), e.getMessage());
  }

  @Test
  void subkeyCertSigningBytesAndEra() throws Exception {
    JsonNode v = vector("subkey_cert");
    SubkeyCert cert = cert();
    signCheck(v, Wire.certSigningBytes(cert));
    List<ControlChain> chains = chains();
    chains.get(0).verifyCert(cert);
    // The transfer carries the subkey; the recovery unlinks it.
    chains.get(1).verifyCert(cert);
    assertFalse(chains.get(2).certIsLive(cert));
    SubkeyCert relabelled =
        new SubkeyCert(
            cert.identityId(),
            cert.controlSeq(),
            cert.subkeyPubkey(),
            "phone",
            cert.issuedAt(),
            null,
            cert.fallbackHubs(),
            cert.signature());
    assertFalse(chains.get(0).certIsLive(relabelled));
    Identity controller = Identity.fromSeed(s(v, "inputs.signer_seed"));
    SubkeyCert built =
        Wire.buildCert(
            controller::sign,
            cert.identityId(),
            cert.controlSeq(),
            cert.subkeyPubkey(),
            cert.deviceLabel(),
            cert.issuedAt());
    assertEquals(cert.signature(), built.signature());
  }

  @Test
  void homeHubListSigningBytesAndEra() throws Exception {
    JsonNode v = vector("home_hub_list");
    HomeHubList list = homeHubs();
    signCheck(v, Wire.homeHubListSigningBytes(list));
    Identity controller = Identity.fromSeed(s(v, "inputs.signer_seed"));
    HomeHubList built =
        Wire.buildHomeHubList(
            controller::sign,
            list.identityId(),
            list.controlSeq(),
            list.hubs(),
            list.issuedAt(),
            list.sequence());
    assertEquals(list.signature(), built.signature());
    List<ControlChain> chains = chains();
    assertTrue(Wire.verifyHomeHubList(list, chains.get(1)));
    // Carried by the recovery.
    assertTrue(Wire.verifyHomeHubList(list, chains.get(2)));
    assertFalse(Wire.verifyHomeHubList(list, chains.get(0)));
    HomeHubList bumped =
        new HomeHubList(
            list.identityId(),
            list.controlSeq(),
            list.hubs(),
            list.issuedAt(),
            list.sequence() + 1,
            list.signature());
    assertFalse(Wire.verifyHomeHubList(bumped, chains.get(1)));
  }

  @Test
  void deviceDhKeyRecordSigningBytesAndChecks() throws Exception {
    JsonNode v = vector("device_dh_key");
    JsonNode i = v.get("inputs");
    assertEquals("subkey_cert", s(i, "signer_cert"));
    signCheck(
        v,
        Wire.deviceKeySigningBytes(
            s(i, "identity_id"),
            s(i, "device_id"),
            s(i, "signer_pubkey"),
            s(i, "dh_pubkey"),
            s(i, "label"),
            u(i, "issued_at")));
    Identity device = Identity.fromSeed(s(i, "signer_seed"));
    DeviceKeyRecord record =
        Wire.buildDeviceKeyRecord(
            device, cert(), s(i, "device_id"), s(i, "dh_pubkey"), s(i, "label"), u(i, "issued_at"));
    assertEquals(hex(v, "signature"), record.signature());
    assertEquals(s(i, "signer_pubkey"), record.signerPubkey());
    List<ControlChain> chains = chains();
    assertTrue(Wire.verifyDeviceKeyRecord(record, chains.get(0), null));
    assertTrue(Wire.verifyDeviceKeyRecord(record, chains.get(1), null));
    assertFalse(Wire.verifyDeviceKeyRecord(record, chains.get(2), null));
    assertFalse(Wire.verifyDeviceKeyRecord(record, null, null));
    DeviceKeyRecord otherKey =
        new DeviceKeyRecord(
            record.identityId(),
            record.deviceId(),
            record.signerPubkey(),
            "ab".repeat(32),
            record.label(),
            record.issuedAt(),
            record.signerCert(),
            record.signature());
    assertFalse(Wire.verifyDeviceKeyRecord(otherKey, chains.get(0), null));
    SubkeyCert c = record.signerCert();
    DeviceKeyRecord wrongCert =
        withCert(
            record,
            new SubkeyCert(
                c.identityId(),
                c.controlSeq(),
                s(i, "identity_id"),
                c.deviceLabel(),
                c.issuedAt(),
                null,
                c.fallbackHubs(),
                c.signature()));
    assertFalse(Wire.verifyDeviceKeyRecord(wrongCert, chains.get(0), null));
    DeviceKeyRecord expired =
        withCert(
            record,
            new SubkeyCert(
                c.identityId(),
                c.controlSeq(),
                c.subkeyPubkey(),
                c.deviceLabel(),
                c.issuedAt(),
                10L,
                c.fallbackHubs(),
                c.signature()));
    assertFalse(Wire.verifyDeviceKeyRecord(expired, chains.get(0), 20L));
  }

  private static DeviceKeyRecord withCert(DeviceKeyRecord r, SubkeyCert cert) {
    return new DeviceKeyRecord(
        r.identityId(),
        r.deviceId(),
        r.signerPubkey(),
        r.dhPubkeyHex(),
        r.label(),
        r.issuedAt(),
        cert,
        r.signature());
  }

  @Test
  void programIdentityKeyFileRoundTripsAndSignsIn() throws Exception {
    ProgramIdentity made = ProgramIdentity.create("bot", 1700000000);
    assertTrue(made.isMaster());
    assertTrue(made.isProgram());
    assertEquals(0, made.chain().sequence());
    made.chain().verifyCert(made.cert());
    assertEquals(made.publicKey(), made.chain().masterSubkey());
    assertNotEquals(made.identityId(), made.publicKey());

    String json = made.keyFileJson();
    JsonNode doc = Json.MAPPER.readTree(json);
    assertEquals("wavvon.identity-keys", doc.get("format").asText());
    assertEquals(1, doc.get("v").asInt());
    assertTrue(doc.get("cert").get("not_after").isNull());
    assertTrue(doc.get("program").asBoolean());

    ProgramIdentity loaded = ProgramIdentity.load(json);
    assertEquals(made.identityId(), loaded.identityId());
    assertEquals(made.publicKey(), loaded.publicKey());
    assertTrue(loaded.isMaster());
    assertEquals(made.chain().headHash(), loaded.chain().headHash());
    byte[] message = new byte[16];
    new SecureRandom().nextBytes(message);
    assertTrue(Identity.verify(made.publicKey(), message, loaded.sign(message)));

    assertThrows(
        IllegalArgumentException.class,
        () -> ProgramIdentity.load("{\"format\":\"something-else\",\"v\":1}"));
    ObjectNode foreign = (ObjectNode) Json.MAPPER.readTree(json);
    foreign.put("subkey_seed_hex", "11".repeat(32));
    assertThrows(ControlChainException.class, () -> ProgramIdentity.load(Json.string(foreign)));
  }
}
