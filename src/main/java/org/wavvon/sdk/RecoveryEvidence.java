package org.wavvon.sdk;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * The evidence a recovery control record carries, so that any peer can re-check it
 * (identity-recovery-flow.md §1, identity-control.md §6): the policy, the request, the guardian
 * proofs and the hub's vouch. A port of Wavvon-server {@code crates/identity/src/recovery.rs},
 * verifying only: a program never sets up or runs a recovery. Pinned by the {@code recovery_*},
 * {@code factor_attestation}, {@code guardian_approval} and {@code control_recovery} vectors.
 */
record RecoveryEvidence(
    RecoveryEvidence.Request request,
    RecoveryEvidence.Policy policy,
    List<RecoveryEvidence.Proof> proofs,
    RecoveryEvidence.Vouch vouch) {
  private static final long MIN_WAIT_SECONDS = 86400;

  RecoveryEvidence {
    proofs = proofs == null ? List.of() : List.copyOf(proofs);
  }

  record PolicyHub(String url, String hubPubkey) {}

  record Factor(String factorId, String kind, String adminHub, List<String> publicData) {
    Factor {
      publicData = publicData == null ? List.of() : List.copyOf(publicData);
    }
  }

  record Policy(
      String identityId,
      long controlSeq,
      long sequence,
      long threshold,
      long waitSeconds,
      List<PolicyHub> homeHubs,
      List<Factor> factors,
      long issuedAt,
      String signature) {}

  record Request(
      String identityId,
      String requestId,
      String runningHub,
      long basedOnSeq,
      String policyHash,
      String homeHubsHash,
      String newController,
      String newSubkey,
      String deviceLabel,
      long openedAt,
      String signature) {}

  record Attestation(
      String identityId,
      String requestHash,
      String factorId,
      String kind,
      String hubPubkey,
      long attestedAt,
      String signature) {}

  record Assertion(
      String credentialIdHex,
      String authenticatorDataHex,
      String clientDataJson,
      String signatureHex) {}

  record Approval(
      String identityId,
      String requestHash,
      String factorId,
      String salt,
      long approvedAt,
      String signerPubkey,
      SubkeyCert signerCert,
      List<ControlRecord> signerChain,
      String signature) {
    Approval {
      signerChain = signerChain == null ? List.of() : List.copyOf(signerChain);
    }
  }

  /** One factor proof; {@code kind} says which fields are set (the hub tags it by kind). */
  record Proof(
      String kind,
      String factorId,
      String signature,
      Attestation attestation,
      String hubPubkey,
      Assertion assertion,
      Approval approval) {
    /** The factor proven: a TOTP or admin proof names it in its attestation. */
    String provenFactorId() {
      if (("totp".equals(kind) || "admin".equals(kind)) && attestation != null) {
        return attestation.factorId();
      }
      return factorId == null ? "" : factorId;
    }
  }

  record Vouch(
      String hubPubkey,
      String requestHash,
      List<String> factorIds,
      long openedAt,
      long vouchedAt,
      String signature) {}

  private static String hash(byte[] signing, String signature) {
    try {
      return Wire.signedRecordHash(signing, signature);
    } catch (IllegalArgumentException e) {
      throw new ControlChainException("signature is not hex", e);
    }
  }

  /** The policy's signing input (recovery-policy/v1): hubs by key, factors by id, data sorted. */
  static byte[] policySigningBytes(Policy p) {
    Wire.Buf o =
        Wire.tag("wavvon/recovery-policy/v1")
            .str(p.identityId())
            .u64(p.controlSeq())
            .u64(p.sequence())
            .u32(p.threshold())
            .u64(p.waitSeconds());
    List<PolicyHub> hubs = new ArrayList<>(p.homeHubs());
    hubs.sort(Comparator.comparing(PolicyHub::hubPubkey, RecoveryEvidence::byUtf8));
    o.u32(hubs.size());
    for (PolicyHub h : hubs) o.str(h.url()).str(h.hubPubkey());
    List<Factor> factors = new ArrayList<>(p.factors());
    factors.sort(Comparator.comparing(Factor::factorId, RecoveryEvidence::byUtf8));
    o.u32(factors.size());
    for (Factor f : factors) {
      o.str(f.factorId()).str(f.kind());
      if (f.adminHub() != null) {
        o.u8(1).str(f.adminHub());
      } else {
        o.u8(0);
      }
      o.sortedStrs(f.publicData());
    }
    return o.u64(p.issuedAt()).bytes();
  }

  private static int byUtf8(String a, String b) {
    return java.util.Arrays.compareUnsigned(Bytes.utf8(a), Bytes.utf8(b));
  }

  static String policyHash(Policy p) {
    return hash(policySigningBytes(p), p.signature());
  }

  /** The request's signing input (recovery-request/v2), signed by the new controller. */
  static byte[] requestSigningBytes(Request r) {
    return Wire.tag("wavvon/recovery-request/v2")
        .str(r.identityId())
        .str(r.requestId())
        .str(r.runningHub())
        .u64(r.basedOnSeq())
        .str(r.policyHash())
        .str(r.homeHubsHash())
        .str(r.newController())
        .str(r.newSubkey())
        .str(r.deviceLabel())
        .u64(r.openedAt())
        .bytes();
  }

  static String requestHash(Request r) {
    return hash(requestSigningBytes(r), r.signature());
  }

  /** What a passkey guardian signs: SHA-256 of the request's signing bytes. */
  static byte[] webAuthnChallenge(Request r) {
    return Wire.sha256(requestSigningBytes(r));
  }

  static byte[] attestationSigningBytes(Attestation a) {
    return Wire.tag("wavvon/factor-attestation/v1")
        .str(a.identityId())
        .str(a.requestHash())
        .str(a.factorId())
        .str(a.kind())
        .str(a.hubPubkey())
        .u64(a.attestedAt())
        .bytes();
  }

  static byte[] approvalSigningBytes(
      String identityId, String requestHash, String factorId, String salt, long approvedAt) {
    return Wire.tag("wavvon/guardian-approval/v1")
        .str(identityId)
        .str(requestHash)
        .str(factorId)
        .str(salt)
        .u64(approvedAt)
        .bytes();
  }

  private static byte[] approvalSigningBytes(Approval a) {
    return approvalSigningBytes(
        a.identityId(), a.requestHash(), a.factorId(), a.salt(), a.approvedAt());
  }

  /** SHA-256(salt || friend id), both decoded from hex, as lowercase hex. */
  static String friendCommitment(String saltHex, String friendIdHex) {
    try {
      return Bytes.toHex(
          Wire.sha256(Bytes.concat(Bytes.fromHex(saltHex), Bytes.fromHex(friendIdHex))));
    } catch (IllegalArgumentException | NullPointerException e) {
      throw new ControlChainException("salt or friend id is not hex", e);
    }
  }

  static byte[] vouchSigningBytes(Vouch v) {
    return Wire.tag("wavvon/recovery-vouch/v1")
        .str(v.hubPubkey())
        .str(v.requestHash())
        .sortedStrs(v.factorIds() == null ? List.of() : v.factorIds())
        .u64(v.openedAt())
        .u64(v.vouchedAt())
        .bytes();
  }

  /** What a recovery phrase key signs for a request (recovery-phrase-proof/v1). */
  static byte[] phraseProofSigningBytes(String requestHash, String factorId) {
    return Wire.tag("wavvon/recovery-phrase-proof/v1").str(requestHash).str(factorId).bytes();
  }

  private static String need(String s) {
    if (s == null) throw new ControlChainException("malformed proof");
    return s;
  }

  /** The stable digest of one proof that the evidence hash binds, lowercase hex. */
  private static String proofDigest(Proof p) {
    Wire.Buf o = new Wire.Buf();
    switch (p.kind() == null ? "" : p.kind()) {
      case "phrase" -> o.u8(1).str(need(p.factorId())).str(need(p.signature()));
      case "totp", "admin" -> {
        Attestation a = p.attestation();
        if (a == null) {
          throw new ControlChainException("a " + p.kind() + " proof needs its attestation");
        }
        o.u8("totp".equals(p.kind()) ? 2 : 3).str(hash(attestationSigningBytes(a), a.signature()));
      }
      case "passkey" -> {
        Assertion w = p.assertion();
        if (w == null) throw new ControlChainException("a passkey proof needs its assertion");
        o.u8(4)
            .str(need(p.factorId()))
            .str(need(p.hubPubkey()))
            .str(w.credentialIdHex())
            .str(w.authenticatorDataHex())
            .str(w.clientDataJson())
            .str(w.signatureHex());
      }
      case "friend" -> {
        Approval g = p.approval();
        if (g == null) throw new ControlChainException("a friend proof needs its approval");
        o.u8(5).str(need(p.factorId())).str(hash(approvalSigningBytes(g), g.signature()));
      }
      default -> throw new ControlChainException("unknown proof kind \"" + p.kind() + "\"");
    }
    return Bytes.toHex(Wire.sha256(o.bytes()));
  }

  /**
   * SHA-256 over recovery-evidence/v1, the request, policy and vouch hashes and the sorted proof
   * digests.
   */
  String hash() {
    List<String> digests = new ArrayList<>();
    for (Proof p : proofs) digests.add(proofDigest(p));
    return Bytes.toHex(
        Wire.sha256(
            Wire.tag("wavvon/recovery-evidence/v1")
                .str(requestHash(request))
                .str(policyHash(policy))
                .str(hash(vouchSigningBytes(vouch), vouch.signature()))
                .sortedStrs(digests)
                .bytes()));
  }

  /**
   * The rules every hub applies: at least two guardians, a threshold in 2..guardians, a wait of a
   * day or more, well-formed guardian data, and no single home hub able to reach the threshold.
   */
  static void validatePolicy(Policy p) {
    List<Factor> factors = p.factors();
    if (factors.size() < 2) throw new ControlChainException("a policy needs at least 2 guardians");
    if (p.threshold() < 2 || p.threshold() > factors.size()) {
      throw new ControlChainException(
          "the threshold must be between 2 and the number of guardians");
    }
    if (Long.compareUnsigned(p.waitSeconds(), MIN_WAIT_SECONDS) < 0) {
      throw new ControlChainException("the waiting period is at least one day");
    }
    List<String> hubs = new ArrayList<>();
    for (PolicyHub h : p.homeHubs()) hubs.add(h.hubPubkey());
    if (hubs.isEmpty()) throw new ControlChainException("a policy names at least one home hub");
    if (new HashSet<>(hubs).size() != hubs.size() || !hubs.stream().allMatch(Wire::isPubkeyHex)) {
      throw new ControlChainException("home hub keys must be distinct 64 hex strings");
    }
    Set<String> ids = new HashSet<>();
    for (Factor f : factors) {
      if (f.factorId() == null || f.factorId().isEmpty() || !ids.add(f.factorId())) {
        throw new ControlChainException("factor ids must be distinct and non-empty");
      }
      validateFactor(f, hubs);
    }
    long totp = factors.stream().filter(f -> "totp".equals(f.kind())).count();
    for (PolicyHub h : p.homeHubs()) {
      long own =
          factors.stream()
              .filter(f -> "admin".equals(f.kind()) && h.hubPubkey().equals(f.adminHub()))
              .count();
      if (totp + own >= p.threshold()) {
        throw new ControlChainException("home hub " + h.url() + " could reach the threshold alone");
      }
    }
  }

  private static void validateFactor(Factor f, List<String> hubs) {
    List<String> data = f.publicData();
    if (!"admin".equals(f.kind()) && f.adminHub() != null) {
      throw new ControlChainException("only an admin guardian names a hub");
    }
    switch (f.kind() == null ? "" : f.kind()) {
      case "phrase" -> {
        if (data.size() != 2 || !data.stream().allMatch(Wire::isPubkeyHex)) {
          throw new ControlChainException("a phrase guardian carries its two public keys");
        }
      }
      case "totp" -> {
        if (!data.isEmpty()) {
          throw new ControlChainException("a TOTP guardian carries no public data");
        }
      }
      case "passkey" -> {
        if (data.isEmpty()) {
          throw new ControlChainException("a passkey guardian carries at least one credential");
        }
        Set<String> at = new HashSet<>();
        for (String d : data) {
          WebAuthn.Credential c = WebAuthn.Credential.parse(d);
          if (!hubs.contains(c.hubPubkey()) || !at.add(c.hubPubkey())) {
            throw new ControlChainException("a passkey has one credential per home hub");
          }
        }
      }
      case "friend" -> {
        if (data.size() != 1 || !Wire.isPubkeyHex(data.get(0))) {
          throw new ControlChainException("a friend guardian carries one commitment");
        }
      }
      case "admin" -> {
        if (f.adminHub() == null) {
          throw new ControlChainException("an admin guardian names a home hub");
        }
        if (!hubs.contains(f.adminHub()) || !data.isEmpty()) {
          throw new ControlChainException("an admin guardian is the admin of one of the home hubs");
        }
      }
      default -> throw new ControlChainException("unknown guardian kind \"" + f.kind() + "\"");
    }
  }

  static RecoveryEvidence parse(JsonNode raw) {
    try {
      RecoveryEvidence e = Json.MAPPER.treeToValue(raw, RecoveryEvidence.class);
      if (e == null) throw new ControlChainException("malformed recovery evidence");
      return e;
    } catch (JsonProcessingException | IllegalArgumentException | NullPointerException e) {
      throw new ControlChainException("malformed recovery evidence", e);
    }
  }

  /**
   * Checks a recovery record's evidence against the chain it extends: the request signed by the new
   * controller and matching the record, the policy live in the previous era and valid, the vouch
   * from the hub the request ran at after the wait, and a proof for every vouched factor.
   *
   * @throws ControlChainException the evidence does not verify
   */
  static void verify(JsonNode raw, ControlRecord record, ControlChain prev) {
    RecoveryEvidence e = parse(raw);
    try {
      e.verifyAgainst(record, prev);
    } catch (NullPointerException | IllegalArgumentException | ArithmeticException ex) {
      throw new ControlChainException("malformed recovery evidence", ex);
    }
  }

  private void verifyAgainst(ControlRecord record, ControlChain prev) {
    if (!hash().equals(record.evidenceHash())) {
      throw new ControlChainException("evidence does not match the record's evidence_hash");
    }
    Request req = request;
    if (!Wire.verifyHex(req.newController(), requestSigningBytes(req), req.signature())) {
      throw new ControlChainException("the request is not signed by its new controller");
    }
    if (!req.identityId().equals(record.identityId())
        || !req.newController().equals(record.controllerPubkey())
        || !req.newSubkey().equals(record.controllerSubkey())
        || req.basedOnSeq() != prev.sequence()) {
      throw new ControlChainException("request does not match the record");
    }
    String policyHash = policyHash(policy);
    if (!policy.identityId().equals(record.identityId()) || !req.policyHash().equals(policyHash)) {
      throw new ControlChainException("policy is not the one the request was made against");
    }
    if (!Wire.sortedUtf8(record.carriedRecords())
        .equals(Wire.sortedUtf8(List.of(req.homeHubsHash(), policyHash)))) {
      throw new ControlChainException(
          "a recovery carries exactly the home hub list and the policy it used");
    }
    validatePolicy(policy);
    if (!prev.anchorsPolicy(policyHash)) {
      throw new ControlChainException("the record it extends does not carry that policy");
    }
    if (!prev.signedRecordIsLive(
        policy.controlSeq(), policySigningBytes(policy), policy.signature())) {
      throw new ControlChainException("the recovery policy is not live in the previous era");
    }
    String requestHash = requestHash(req);
    Vouch v = vouch;
    if (policy.homeHubs().stream().noneMatch(h -> h.hubPubkey().equals(v.hubPubkey()))
        || !v.hubPubkey().equals(req.runningHub())) {
      throw new ControlChainException("the vouch is not from the hub the request ran at");
    }
    if (!Wire.verifyHex(v.hubPubkey(), vouchSigningBytes(v), v.signature())) {
      throw new ControlChainException("the vouch is not signed by its hub");
    }
    if (!v.requestHash().equals(requestHash) || v.openedAt() != req.openedAt()) {
      throw new ControlChainException("vouch is for another request");
    }
    long waitEnds =
        Long.compareUnsigned(v.openedAt(), -1L - policy.waitSeconds()) > 0
            ? -1L
            : v.openedAt() + policy.waitSeconds();
    if (Long.compareUnsigned(v.vouchedAt(), waitEnds) < 0
        || Long.compareUnsigned(record.issuedAt(), v.vouchedAt()) < 0) {
      throw new ControlChainException("the waiting period had not elapsed");
    }
    List<String> vouched = v.factorIds();
    if (new HashSet<>(vouched).size() != vouched.size() || vouched.size() < policy.threshold()) {
      throw new ControlChainException("the vouch names fewer than K distinct factors");
    }
    Set<String> proven = new HashSet<>();
    for (Proof p : proofs) {
      if (!proven.add(p.provenFactorId())) {
        throw new ControlChainException("two proofs for one factor");
      }
      verifyProof(p, requestHash, v.hubPubkey());
    }
    if (!proven.containsAll(vouched)) {
      throw new ControlChainException("a vouched factor has no proof");
    }
  }

  private void verifyProof(Proof p, String requestHash, String vouchingHub) {
    Factor f =
        policy.factors().stream()
            .filter(x -> x.factorId().equals(p.provenFactorId()))
            .findFirst()
            .orElseThrow(() -> new ControlChainException("proof for a factor not in the policy"));
    if (!f.kind().equals(p.kind())) {
      throw new ControlChainException("proof kind does not match the factor");
    }
    switch (p.kind()) {
      case "phrase" -> {
        if (!Wire.verifyHex(
            f.publicData().get(0),
            phraseProofSigningBytes(requestHash, need(p.factorId())),
            p.signature())) {
          throw new ControlChainException("the phrase proof does not verify");
        }
      }
      case "totp", "admin" -> {
        Attestation a = p.attestation();
        String hub = "totp".equals(p.kind()) ? vouchingHub : f.adminHub();
        if (!p.kind().equals(a.kind())
            || !requestHash.equals(a.requestHash())
            || !request.identityId().equals(a.identityId())
            || !a.hubPubkey().equals(hub)) {
          throw new ControlChainException("attestation is for another request or another hub");
        }
        if (!Wire.verifyHex(a.hubPubkey(), attestationSigningBytes(a), a.signature())) {
          throw new ControlChainException("the attestation is not signed by its hub");
        }
      }
      case "passkey" -> {
        for (String d : f.publicData()) {
          WebAuthn.Credential c;
          try {
            c = WebAuthn.Credential.parse(d);
          } catch (ControlChainException e) {
            continue;
          }
          if (c.hubPubkey().equals(p.hubPubkey())) {
            WebAuthn.verifyAssertion(c, webAuthnChallenge(request), p.assertion());
            return;
          }
        }
        throw new ControlChainException("no credential registered at that hub");
      }
      case "friend" -> {
        Approval g = p.approval();
        if (!request.identityId().equals(g.identityId())
            || !requestHash.equals(g.requestHash())
            || !f.factorId().equals(g.factorId())) {
          throw new ControlChainException("approval is for another request");
        }
        verifyApproval(g, f.publicData().get(0));
      }
      default -> throw new ControlChainException("unknown proof kind \"" + p.kind() + "\"");
    }
  }

  private static void verifyApproval(Approval a, String commitment) {
    SubkeyCert cert = a.signerCert();
    if (cert == null) throw new ControlChainException("the approval carries no cert");
    String friend = cert.identityId();
    if (!friendCommitment(a.salt(), friend).equals(commitment)) {
      throw new ControlChainException("the approval does not match the guardian commitment");
    }
    if (!cert.subkeyPubkey().equals(a.signerPubkey())) {
      throw new ControlChainException("the cert is not the signer's");
    }
    ControlChain.verify(friend, a.signerChain()).verifyCert(cert);
    if (!Wire.verifyHex(a.signerPubkey(), approvalSigningBytes(a), a.signature())) {
      throw new ControlChainException("the approval is not signed by the friend's device");
    }
  }
}
