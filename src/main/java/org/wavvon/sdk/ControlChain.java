package org.wavvon.sdk;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * A verified control chain (identity-control.md §4-6): signed, sequence-numbered, hash-linked
 * records that say which controller key acts for an identity id. The id is the public half of a
 * one-time genesis key that signs record 0 and is then destroyed. Record {@code i} has sequence
 * {@code i}. Build one with {@link #verify}; it never changes afterwards.
 *
 * <p>A port of Wavvon-server {@code crates/identity/src/control.rs}, pinned by the {@code
 * control_genesis}, {@code control_transfer} and {@code control_recovery} vectors.
 */
public final class ControlChain {
  private final String identityId;
  private final List<ControlRecord> records = new ArrayList<>();
  private final List<String> hashes = new ArrayList<>();

  private ControlChain(String identityId, ControlRecord genesis) {
    this.identityId = identityId;
    records.add(genesis);
    hashes.add(recordHash(genesis));
  }

  /**
   * @return the identity id
   */
  public String identityId() {
    return identityId;
  }

  /**
   * @return the records, genesis first
   */
  public List<ControlRecord> records() {
    return List.copyOf(records);
  }

  /**
   * @return the last record
   */
  public ControlRecord head() {
    return records.get(records.size() - 1);
  }

  /**
   * @return the identity's control sequence: the head's
   */
  public long sequence() {
    return records.size() - 1;
  }

  /**
   * @return the head's record hash, lowercase hex
   */
  public String headHash() {
    return hashes.get(hashes.size() - 1);
  }

  /**
   * @return the controller key of the head's era
   */
  public String headController() {
    return head().controllerPubkey();
  }

  /**
   * @return the master device's subkey at the head
   */
  public String masterSubkey() {
    return head().controllerSubkey();
  }

  /**
   * @return the sequence of the last recovery record, 0 when there is none
   */
  public long lastRecovery() {
    for (int i = records.size() - 1; i >= 0; i--) {
      if (ControlKind.RECOVERY.equals(records.get(i).kind())) return records.get(i).sequence();
    }
    return 0;
  }

  /**
   * @param sequence a record's sequence
   * @return the record hash at it
   * @throws IndexOutOfBoundsException the chain is shorter
   */
  public String hashAt(long sequence) {
    return hashes.get(Math.toIntExact(sequence));
  }

  /**
   * @param sequence a record's sequence
   * @return the controller key of the era that began at it, or null
   */
  public String controllerAt(long sequence) {
    return sequence >= 0 && sequence < records.size()
        ? records.get((int) sequence).controllerPubkey()
        : null;
  }

  /**
   * Checks a device cert: for this identity, signed by the controller of its era, live at the head
   * (signed in the head's era, or its subkey carried by the head). Its expiry is the caller's.
   *
   * @param cert the cert
   * @throws ControlChainException the cert is not live under this chain
   */
  public void verifyCert(SubkeyCert cert) {
    if (cert == null || !identityId.equals(cert.identityId())) {
      throw new ControlChainException("cert is for another identity");
    }
    if (cert.subkeyPubkey() == null || cert.deviceLabel() == null || cert.signature() == null) {
      throw new ControlChainException("malformed cert");
    }
    if (!controllerSigned(cert.controlSeq(), Wire.certSigningBytes(cert), cert.signature())) {
      throw new ControlChainException("cert is not signed by its era's controller");
    }
    if (!isLiveSubkey(cert.controlSeq(), cert.subkeyPubkey())) {
      throw new ControlChainException("cert is from an older era and the head does not carry it");
    }
  }

  /**
   * @param cert the cert
   * @return {@link #verifyCert} as a boolean
   */
  public boolean certIsLive(SubkeyCert cert) {
    try {
      verifyCert(cert);
      return true;
    } catch (ControlChainException e) {
      return false;
    }
  }

  boolean controllerSigned(long controlSeq, byte[] signingBytes, String signatureHex) {
    String controller = controllerAt(controlSeq);
    return controller != null && Wire.verifyHex(controller, signingBytes, signatureHex);
  }

  /** The era rule for a signed record that is not a subkey. */
  boolean isLiveRecord(long controlSeq, String recordHash) {
    return controlSeq == sequence() || head().carriedRecords().contains(recordHash);
  }

  boolean isLiveSubkey(long controlSeq, String subkey) {
    return controlSeq == sequence() || head().carriedSubkeys().contains(subkey);
  }

  /** Whether the head carries this policy: only then can a recovery that extends it use it. */
  boolean anchorsPolicy(String policyHash) {
    return head().carriedRecords().contains(policyHash);
  }

  /** A record signed by the controller of {@code controlSeq} that is live at the head. */
  boolean signedRecordIsLive(long controlSeq, byte[] signingBytes, String signatureHex) {
    if (signatureHex == null || !controllerSigned(controlSeq, signingBytes, signatureHex)) {
      return false;
    }
    return isLiveRecord(controlSeq, Wire.signedRecordHash(signingBytes, signatureHex));
  }

  /**
   * Verifies a whole chain: genesis against the id, each prev_hash, each transfer against the
   * previous controller, each recovery against its evidence.
   *
   * @param identityId the identity the chain must belong to
   * @param records the records, genesis first
   * @return the verified chain
   * @throws ControlChainException the chain does not verify
   */
  public static ControlChain verify(String identityId, List<ControlRecord> records) {
    if (records == null || records.isEmpty()) throw new ControlChainException("an empty chain");
    for (ControlRecord r : records) requireFields(r);
    ControlRecord g = records.get(0);
    if (!ControlKind.GENESIS.equals(g.kind())
        || g.sequence() != 0
        || !g.prevHash().isEmpty()
        || !g.carriedSubkeys().isEmpty()
        || !g.carriedRecords().isEmpty()
        || !g.evidenceHash().isEmpty()
        || g.evidence() != null) {
      throw new ControlChainException("malformed genesis record");
    }
    if (!Wire.isPubkeyHex(g.identityId())
        || !Wire.isPubkeyHex(g.controllerPubkey())
        || !Wire.isPubkeyHex(g.controllerSubkey())) {
      throw new ControlChainException("genesis keys must be 64 lowercase hex characters");
    }
    if (g.controllerPubkey().equals(g.identityId())) {
      throw new ControlChainException("the controller key must not be the genesis key");
    }
    if (!Wire.verifyHex(g.identityId(), signingBytes(g), g.signature())) {
      throw new ControlChainException("genesis is not signed by the identity id");
    }
    if (!g.identityId().equals(identityId)) {
      throw new ControlChainException("chain is for another identity");
    }
    ControlChain chain = new ControlChain(identityId, g);
    for (int i = 1; i < records.size(); i++) chain.push(records.get(i));
    return chain;
  }

  private static void requireFields(ControlRecord r) {
    if (r == null
        || r.identityId() == null
        || r.kind() == null
        || r.controllerPubkey() == null
        || r.controllerSubkey() == null
        || r.signature() == null) {
      throw new ControlChainException("a control record misses a field");
    }
  }

  private void push(ControlRecord r) {
    ControlRecord head = head();
    if (!r.identityId().equals(identityId)) {
      throw new ControlChainException("record is for another identity");
    }
    if (r.sequence() != head.sequence() + 1) {
      throw new ControlChainException(
          "record " + r.sequence() + " does not follow " + head.sequence());
    }
    if (!r.prevHash().equals(headHash())) {
      throw new ControlChainException("prev_hash does not match the head");
    }
    if (!Wire.isPubkeyHex(r.controllerPubkey()) || !Wire.isPubkeyHex(r.controllerSubkey())) {
      throw new ControlChainException("keys must be 64 lowercase hex characters");
    }
    for (ControlRecord x : records) {
      if (x.controllerPubkey().equals(r.controllerPubkey())) {
        throw new ControlChainException("a controller key is never reused");
      }
    }
    byte[] sb = signingBytes(r);
    switch (r.kind()) {
      case ControlKind.GENESIS -> throw new ControlChainException("genesis is only record 0");
      case ControlKind.TRANSFER -> {
        if (!r.evidenceHash().isEmpty() || r.evidence() != null) {
          throw new ControlChainException("a transfer carries no evidence");
        }
        if (!Wire.verifyHex(head.controllerPubkey(), sb, r.signature())) {
          throw new ControlChainException("transfer is not signed by the outgoing controller");
        }
        if (!r.carriedSubkeys().contains(r.controllerSubkey())
            || !r.carriedSubkeys().contains(head.controllerSubkey())) {
          throw new ControlChainException(
              "a transfer keeps the new and the old master device linked");
        }
      }
      case ControlKind.RECOVERY -> {
        if (!r.carriedSubkeys().isEmpty()) {
          throw new ControlChainException("a recovery carries no subkeys");
        }
        if (!Wire.verifyHex(r.controllerPubkey(), sb, r.signature())) {
          throw new ControlChainException("recovery is not signed by the incoming controller");
        }
        if (r.evidence() == null) throw new ControlChainException("a recovery needs its evidence");
        RecoveryEvidence.verify(r.evidence(), r, this);
      }
      default -> throw new ControlChainException("unknown record kind \"" + r.kind() + "\"");
    }
    records.add(r);
    hashes.add(recordHash(r));
  }

  /**
   * The signing input of a control record (identity-control/v1). The evidence is not signed: its
   * hash is.
   */
  static byte[] signingBytes(ControlRecord r) {
    return Wire.tag("wavvon/identity-control/v1")
        .str(r.identityId())
        .u64(r.sequence())
        .str(r.prevHash())
        .str(r.kind())
        .str(r.controllerPubkey())
        .str(r.controllerSubkey())
        .sortedStrs(r.carriedSubkeys())
        .sortedStrs(r.carriedRecords())
        .u64(r.issuedAt())
        .str(r.evidenceHash())
        .bytes();
  }

  /** SHA-256(signing bytes || signature), lowercase hex: the next record's prev_hash. */
  static String recordHash(ControlRecord r) {
    try {
      return Wire.signedRecordHash(signingBytes(r), r.signature());
    } catch (IllegalArgumentException e) {
      throw new ControlChainException("signature is not hex", e);
    }
  }

  /** Record 0 of a new identity, signed by the genesis key. */
  static ControlRecord genesis(
      Ed25519Key genesis, String controllerPubkey, String controllerSubkey, long issuedAt) {
    ControlRecord r =
        new ControlRecord(
            genesis.publicHex(),
            0,
            "",
            ControlKind.GENESIS,
            controllerPubkey,
            controllerSubkey,
            List.of(),
            List.of(),
            issuedAt,
            "",
            "",
            null);
    return r.withSignature(Bytes.toHex(genesis.sign(signingBytes(r))));
  }

  enum ForkOutcome {
    SAME,
    KEEP_FIRST,
    KEEP_SECOND,
    CONFLICT
  }

  enum Verdict {
    SAME,
    ADVANCES,
    REPLACED,
    LOSES
  }

  record Comparison(Verdict verdict, long at) {}

  /**
   * The fork rule (identity-control.md §6): a recovery wins over a transfer, the lower record hash
   * decides between two recoveries, and two transfers are an identity conflict. Both must extend
   * the same head.
   */
  static ForkOutcome forkWinner(ControlRecord a, ControlRecord b) {
    if (!Objects.equals(a.identityId(), b.identityId())
        || a.sequence() != b.sequence()
        || !a.prevHash().equals(b.prevHash())) {
      throw new ControlChainException("records do not extend the same head");
    }
    String ha = recordHash(a);
    String hb = recordHash(b);
    if (ha.equals(hb)) return ForkOutcome.SAME;
    if (!ControlKind.RECOVERY.equals(a.kind()) && !ControlKind.RECOVERY.equals(b.kind())) {
      return ForkOutcome.CONFLICT;
    }
    if (!Objects.equals(a.kind(), b.kind())) {
      return ControlKind.RECOVERY.equals(a.kind())
          ? ForkOutcome.KEEP_FIRST
          : ForkOutcome.KEEP_SECOND;
    }
    return ha.compareTo(hb) < 0 ? ForkOutcome.KEEP_FIRST : ForkOutcome.KEEP_SECOND;
  }

  /**
   * Compares two verified chains of one identity (identity-control.md §6). A fetched chain that is
   * a strict prefix of the known one is a rollback; two transfers off one record are a conflict.
   *
   * @throws ControlRollbackException the fetched chain is below the known one
   * @throws IdentityConflictException two transfers extend the same record
   */
  static Comparison compare(ControlChain known, ControlChain fetched, String hubUrl) {
    if (!known.identityId.equals(fetched.identityId)) {
      throw new ControlChainException("chain is for another identity");
    }
    long common = Math.min(known.sequence(), fetched.sequence());
    for (long i = 0; i <= common; i++) {
      String ha = known.hashAt(i);
      String hb = fetched.hashAt(i);
      if (ha.equals(hb)) continue;
      return switch (forkWinner(known.records.get((int) i), fetched.records.get((int) i))) {
        case CONFLICT -> throw new IdentityConflictException(known.identityId, ha, hb);
        case KEEP_SECOND -> new Comparison(Verdict.REPLACED, i);
        default -> new Comparison(Verdict.LOSES, i);
      };
    }
    if (fetched.sequence() < known.sequence()) {
      throw new ControlRollbackException(
          known.identityId, known.sequence(), fetched.sequence(), hubUrl);
    }
    return new Comparison(
        fetched.sequence() > known.sequence() ? Verdict.ADVANCES : Verdict.SAME, 0);
  }
}
