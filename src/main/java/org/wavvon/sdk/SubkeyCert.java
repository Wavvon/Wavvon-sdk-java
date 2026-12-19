package org.wavvon.sdk;

import java.util.List;

/**
 * A device's certificate (wire-format.md, SubkeyCert v2): the controller of era {@code controlSeq}
 * links {@code subkeyPubkey} to {@code identityId}.
 *
 * @param identityId the identity the subkey belongs to
 * @param controlSeq the era whose controller signed the cert
 * @param subkeyPubkey the device subkey, lowercase hex
 * @param deviceLabel the device's name
 * @param issuedAt Unix seconds
 * @param notAfter when the cert stops being good, Unix seconds; null for never
 * @param fallbackHubs hubs to try when the home hubs are unreachable
 * @param signature the controller's Ed25519 signature, hex
 */
public record SubkeyCert(
    String identityId,
    long controlSeq,
    String subkeyPubkey,
    String deviceLabel,
    long issuedAt,
    Long notAfter,
    List<String> fallbackHubs,
    String signature) {
  /**
   * Fills in a missing hub list.
   *
   * @param identityId the identity the subkey belongs to
   * @param controlSeq the era whose controller signed the cert
   * @param subkeyPubkey the device subkey, lowercase hex
   * @param deviceLabel the device's name
   * @param issuedAt Unix seconds
   * @param notAfter when the cert stops being good, Unix seconds; null for never
   * @param fallbackHubs hubs to try when the home hubs are unreachable
   * @param signature the controller's Ed25519 signature, hex
   */
  public SubkeyCert {
    fallbackHubs = fallbackHubs == null ? List.of() : List.copyOf(fallbackHubs);
  }
}
