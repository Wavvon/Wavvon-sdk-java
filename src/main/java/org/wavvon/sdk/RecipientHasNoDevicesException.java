package org.wavvon.sdk;

/** No control chain is known for the identity, so none of its devices can be trusted. */
public class RecipientHasNoDevicesException extends WavvonException {
  private final String identityId;

  /**
   * @param identityId the identity
   */
  public RecipientHasNoDevicesException(String identityId) {
    super("no control chain is known for " + identityId);
    this.identityId = identityId;
  }

  /**
   * @return the identity
   */
  public String identityId() {
    return identityId;
  }
}
