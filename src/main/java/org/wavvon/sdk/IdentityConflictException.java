package org.wavvon.sdk;

/**
 * Two transfers extend the same head of an identity, possible only with a stolen controller key.
 * Its devices are refused until the program calls {@link Devices#acceptIdentityHead(String)}.
 */
public class IdentityConflictException extends WavvonException {
  private final String identityId;
  private final String pinnedHead;
  private final String fetchedHead;

  /**
   * @param identityId the identity
   * @param pinnedHead the record hash pinned
   * @param fetchedHead the competing record hash
   */
  public IdentityConflictException(String identityId, String pinnedHead, String fetchedHead) {
    super("two control records extend the same head of " + identityId + ": an identity conflict");
    this.identityId = identityId;
    this.pinnedHead = pinnedHead;
    this.fetchedHead = fetchedHead;
  }

  /**
   * @return the identity
   */
  public String identityId() {
    return identityId;
  }

  /**
   * @return the record hash pinned
   */
  public String pinnedHead() {
    return pinnedHead;
  }

  /**
   * @return the competing record hash
   */
  public String fetchedHead() {
    return fetchedHead;
  }
}
