package org.wavvon.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.List;

/**
 * One record of an identity's control chain (identity-control.md §4), in the hub's JSON shape.
 *
 * @param identityId the identity id: the genesis public key
 * @param sequence 0 for genesis, then +1 per record
 * @param prevHash the previous record's hash; empty for genesis
 * @param kind a {@link ControlKind} value
 * @param controllerPubkey the controller key of the era this record opens
 * @param controllerSubkey the master device's subkey in that era
 * @param carriedSubkeys device subkeys of the previous era that stay linked (transfer only)
 * @param carriedRecords hashes of signed records of the previous era that stay alive
 * @param issuedAt Unix seconds
 * @param evidenceHash the hash of {@code evidence} (recovery only); empty otherwise
 * @param signature the Ed25519 signature, hex
 * @param evidence a recovery's evidence, as served: not signed, bound by {@code evidenceHash}; null
 *     otherwise
 */
public record ControlRecord(
    String identityId,
    long sequence,
    String prevHash,
    String kind,
    String controllerPubkey,
    String controllerSubkey,
    List<String> carriedSubkeys,
    List<String> carriedRecords,
    long issuedAt,
    String evidenceHash,
    String signature,
    JsonNode evidence) {
  /**
   * Fills in the optional fields.
   *
   * @param identityId the identity id: the genesis public key
   * @param sequence 0 for genesis, then +1 per record
   * @param prevHash the previous record's hash; empty for genesis
   * @param kind a {@link ControlKind} value
   * @param controllerPubkey the controller key of the era this record opens
   * @param controllerSubkey the master device's subkey in that era
   * @param carriedSubkeys device subkeys of the previous era that stay linked (transfer only)
   * @param carriedRecords hashes of signed records of the previous era that stay alive
   * @param issuedAt Unix seconds
   * @param evidenceHash the hash of {@code evidence} (recovery only); empty otherwise
   * @param signature the Ed25519 signature, hex
   * @param evidence a recovery's evidence, as served: not signed, bound by {@code evidenceHash};
   *     null
   */
  public ControlRecord {
    prevHash = prevHash == null ? "" : prevHash;
    carriedSubkeys = carriedSubkeys == null ? List.of() : List.copyOf(carriedSubkeys);
    carriedRecords = carriedRecords == null ? List.of() : List.copyOf(carriedRecords);
    evidenceHash = evidenceHash == null ? "" : evidenceHash;
    evidence = evidence == null || evidence.isNull() || evidence.isMissingNode() ? null : evidence;
  }

  /**
   * @param signature the new signature, hex
   * @return a copy with {@code signature} replaced
   */
  public ControlRecord withSignature(String signature) {
    return new ControlRecord(
        identityId,
        sequence,
        prevHash,
        kind,
        controllerPubkey,
        controllerSubkey,
        carriedSubkeys,
        carriedRecords,
        issuedAt,
        evidenceHash,
        signature,
        evidence);
  }

  /**
   * @param evidence the new evidence, or null
   * @return a copy with {@code evidence} replaced
   */
  public ControlRecord withEvidence(JsonNode evidence) {
    return new ControlRecord(
        identityId,
        sequence,
        prevHash,
        kind,
        controllerPubkey,
        controllerSubkey,
        carriedSubkeys,
        carriedRecords,
        issuedAt,
        evidenceHash,
        signature,
        evidence);
  }
}
