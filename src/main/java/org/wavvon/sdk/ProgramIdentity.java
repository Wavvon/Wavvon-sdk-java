package org.wavvon.sdk;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.function.UnaryOperator;

/**
 * A program identity (identity-control.md, identity-control-rollout.md §2): a stable identity id
 * under a control chain, a controller key that signs what the identity says, and this device's
 * subkey, certified by the controller. A program is a one-device identity: it is its own master,
 * links no other device and has no recovery. It signs in with the subkey; the cert and the chain
 * ride along at every login, so the hub seats the identity id.
 *
 * <p>Build one with {@link #create} or {@link #load} and persist {@link #keyFileJson()}: the same
 * {@code wavvon.identity-keys} v1 file the JavaScript, Go, Python and .NET SDKs read and write.
 * Losing it loses the identity for good.
 */
public final class ProgramIdentity extends Identity {
  /** The key file format. */
  public static final String KEY_FILE_FORMAT = "wavvon.identity-keys";

  private final Ed25519Key subkey;
  private final String identityId;
  private final String deviceLabel;
  private final SubkeyCert cert;
  private final boolean program;
  // Kept for a key file a client made: a program never uses them, but must not drop them.
  private final String candidateSeedHex;
  private final String blobKeyHex;
  private final Object gate = new Object();
  private Ed25519Key controller;
  private ControlChain chain;

  private ProgramIdentity(
      Ed25519Key subkey,
      String identityId,
      String deviceLabel,
      SubkeyCert cert,
      ControlChain chain,
      Ed25519Key controller,
      boolean program,
      String candidateSeedHex,
      String blobKeyHex) {
    this.subkey = subkey;
    this.identityId = identityId;
    this.deviceLabel = deviceLabel;
    this.cert = cert;
    this.chain = chain;
    this.controller = controller;
    this.program = program;
    this.candidateSeedHex = candidateSeedHex;
    this.blobKeyHex = blobKeyHex;
  }

  /**
   * Makes a new program identity: a genesis key that signs record 0 and is then dropped, a
   * controller key and this device's subkey, both random, and the subkey's cert in era 0. No home
   * hub: the program names it with {@link Devices#publishHomeHubs(List)}.
   *
   * @param deviceLabel this device's name, shown with its records
   * @return the identity
   */
  public static ProgramIdentity create(String deviceLabel) {
    return create(deviceLabel, Instant.now().getEpochSecond());
  }

  /**
   * {@link #create(String)} at a given time.
   *
   * @param deviceLabel this device's name, shown with its records
   * @param issuedAt Unix seconds
   * @return the identity
   */
  public static ProgramIdentity create(String deviceLabel, long issuedAt) {
    String label = deviceLabel == null ? "" : deviceLabel;
    Ed25519Key controller = Ed25519Key.random();
    Ed25519Key subkey = Ed25519Key.random();
    ControlRecord record =
        ControlChain.genesis(
            Ed25519Key.random(), controller.publicHex(), subkey.publicHex(), issuedAt);
    ControlChain chain = ControlChain.verify(record.identityId(), List.of(record));
    SubkeyCert cert =
        Wire.buildCert(
            controller::sign, chain.identityId(), 0, subkey.publicHex(), label, issuedAt);
    return new ProgramIdentity(
        subkey, chain.identityId(), label, cert, chain, controller, true, null, null);
  }

  /**
   * Reads a key file ({@link #keyFileJson()}'s output, or one another SDK wrote). The chain is
   * verified, the cert must name the subkey and be live at the head, and a controller key that is
   * not the head's is dropped.
   *
   * @param keyFileJson the key file
   * @return the identity
   * @throws IllegalArgumentException the text is not a Wavvon identity key file
   * @throws ControlChainException the chain or the cert does not verify
   */
  public static ProgramIdentity load(String keyFileJson) {
    JsonNode f;
    try {
      f = Json.MAPPER.readTree(keyFileJson);
    } catch (JsonProcessingException e) {
      throw new IllegalArgumentException("not a key file: " + e.getOriginalMessage(), e);
    }
    if (f == null
        || !f.isObject()
        || !KEY_FILE_FORMAT.equals(f.path("format").asText(null))
        || f.path("v").asInt(0) != 1) {
      throw new IllegalArgumentException("not a Wavvon identity key file");
    }
    String identityId = f.path("identity_id").asText("");
    List<ControlRecord> records = new ArrayList<>();
    SubkeyCert cert;
    try {
      for (JsonNode r : f.path("control"))
        records.add(Json.MAPPER.treeToValue(r, ControlRecord.class));
      JsonNode c = f.get("cert");
      cert = c == null || c.isNull() ? null : Json.MAPPER.treeToValue(c, SubkeyCert.class);
    } catch (JsonProcessingException | IllegalArgumentException | NullPointerException e) {
      throw new IllegalArgumentException("the key file's chain or cert is malformed", e);
    }
    ControlChain chain = ControlChain.verify(identityId, records);
    Ed25519Key subkey = keyOf(f, "subkey_seed_hex", "subkey seed");
    if (cert == null
        || !subkey.publicHex().equals(cert.subkeyPubkey())
        || !chain.certIsLive(cert)) {
      throw new ControlChainException(
          "the cert does not link this device's subkey under the chain's head");
    }
    Ed25519Key controller = null;
    if (!f.path("controller_seed_hex").asText("").isEmpty()) {
      controller = keyOf(f, "controller_seed_hex", "controller seed");
      if (!controller.publicHex().equals(chain.headController())) controller = null;
    }
    return new ProgramIdentity(
        subkey,
        identityId,
        f.path("device_label").asText(""),
        cert,
        chain,
        controller,
        f.path("program").asBoolean(false),
        emptyToNull(f.path("candidate_seed_hex").asText("")),
        emptyToNull(f.path("blob_key_hex").asText("")));
  }

  private static String emptyToNull(String s) {
    return s.isEmpty() ? null : s;
  }

  private static Ed25519Key keyOf(JsonNode f, String field, String what) {
    try {
      return new Ed25519Key(Bytes.fromHex(f.path(field).asText("")));
    } catch (IllegalArgumentException e) {
      throw new IllegalArgumentException("the key file's " + what + " is not 32 bytes of hex", e);
    }
  }

  /**
   * @return the key that signs in: this device's subkey, lowercase hex
   */
  @Override
  public String publicKey() {
    return subkey.publicHex();
  }

  @Override
  public byte[] sign(byte[] message) {
    return subkey.sign(message);
  }

  /**
   * @return the stable identity id: what peers pin and hubs seat
   */
  public String identityId() {
    return identityId;
  }

  /**
   * @return this device's name
   */
  public String deviceLabel() {
    return deviceLabel;
  }

  /**
   * @return this device's cert, presented at every login
   */
  public SubkeyCert cert() {
    return cert;
  }

  /**
   * @return whether the key file was made for a program (one device, never linked, never recovered)
   */
  public boolean isProgram() {
    return program;
  }

  /**
   * @return the control chain as this device last saw it: its own pin
   */
  public ControlChain chain() {
    synchronized (gate) {
      return chain;
    }
  }

  /**
   * @return whether this device holds the head's controller key
   */
  public boolean isMaster() {
    synchronized (gate) {
      return controller != null;
    }
  }

  /**
   * The key file to persist, as indented JSON. It holds private keys: keep it as private as any
   * private key and never send it anywhere.
   *
   * @return the key file
   */
  public String keyFileJson() {
    ObjectNode f = Json.MAPPER.createObjectNode();
    synchronized (gate) {
      f.put("format", KEY_FILE_FORMAT);
      f.put("v", 1);
      f.put("identity_id", identityId);
      f.put("device_label", deviceLabel);
      f.put("subkey_seed_hex", subkey.seedHex());
      ObjectNode c = Json.MAPPER.valueToTree(cert);
      // The cert's not_after is written as null, as the other SDKs write it.
      if (cert.notAfter() == null) c.putNull("not_after");
      f.set("cert", c);
      f.set("control", Json.MAPPER.valueToTree(chain.records()));
      if (controller != null) f.put("controller_seed_hex", controller.seedHex());
      if (candidateSeedHex != null) f.put("candidate_seed_hex", candidateSeedHex);
      if (blobKeyHex != null) f.put("blob_key_hex", blobKeyHex);
      if (program) f.put("program", true);
    }
    try {
      return Json.MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(f);
    } catch (JsonProcessingException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Takes a newer chain of this identity (read from a home hub, or announced by {@link
   * WsEvent.IdentityControlChanged}). It is verified here; one below what this device holds throws
   * {@link ControlRollbackException}, two transfers {@link IdentityConflictException}, and a losing
   * fork changes nothing. A controller key that is no longer the head's is dropped. Persist {@link
   * #keyFileJson()} afterwards.
   *
   * @param records the chain, genesis first
   * @param hubUrl the hub that served it; empty for unknown
   * @return whether the chain changed
   * @throws ControlChainException the chain does not verify
   */
  public boolean adoptChain(List<ControlRecord> records, String hubUrl) {
    ControlChain fetched = ControlChain.verify(identityId, records);
    synchronized (gate) {
      ControlChain.Comparison cmp = ControlChain.compare(chain, fetched, hubUrl);
      if (cmp.verdict() == ControlChain.Verdict.SAME
          || cmp.verdict() == ControlChain.Verdict.LOSES) {
        return false;
      }
      chain = fetched;
      if (controller != null && !controller.publicHex().equals(fetched.headController())) {
        controller = null;
      }
      return true;
    }
  }

  /** What {@code /auth/verify} needs beside the signature. */
  record LoginProof(SubkeyCert cert, List<ControlRecord> chain) {}

  LoginProof loginProof() {
    synchronized (gate) {
      return new LoginProof(cert, chain.records());
    }
  }

  /** Signs as the head's controller, with the chain it signs at. */
  record Master(UnaryOperator<byte[]> sign, ControlChain chain) {}

  /**
   * @throws NotMasterException this device is not the master
   */
  Master master(String what) {
    synchronized (gate) {
      Ed25519Key c = controller;
      if (c == null) throw new NotMasterException(what);
      return new Master(c::sign, chain);
    }
  }

  /**
   * @return a description naming the identity id, never a key
   */
  @Override
  public String toString() {
    return "ProgramIdentity(" + identityId + ")";
  }
}
