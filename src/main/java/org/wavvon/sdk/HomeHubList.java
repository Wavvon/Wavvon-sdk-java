package org.wavvon.sdk;

import java.util.List;

/**
 * The hubs an identity names as its home, in order of preference (wire-format.md, HomeHubList v2),
 * signed by the controller of era {@code controlSeq}.
 *
 * @param identityId the identity
 * @param controlSeq the era whose controller signed the list
 * @param hubs the hub URLs
 * @param issuedAt Unix seconds
 * @param sequence grows with every new list; a hub keeps the highest
 * @param signature the controller's Ed25519 signature, hex
 */
public record HomeHubList(
    String identityId,
    long controlSeq,
    List<String> hubs,
    long issuedAt,
    long sequence,
    String signature) {
  /**
   * Copies the hub list.
   *
   * @param identityId the identity
   * @param controlSeq the era whose controller signed the list
   * @param hubs the hub URLs
   * @param issuedAt Unix seconds
   * @param sequence grows with every new list; a hub keeps the highest
   * @param signature the controller's Ed25519 signature, hex
   */
  public HomeHubList {
    hubs = hubs == null ? null : List.copyOf(hubs);
  }
}
