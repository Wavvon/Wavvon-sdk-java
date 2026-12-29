package org.wavvon.sdk;

/**
 * A device record a peer presented (in a voice roster) does not verify: its chain, its signature or
 * its cert's expiry.
 */
public class InvalidDeviceRecordException extends WavvonException {
  private final String publicKey;

  /**
   * @param publicKey the peer
   */
  public InvalidDeviceRecordException(String publicKey) {
    super("the device record presented by " + publicKey + " does not verify");
    this.publicKey = publicKey;
  }

  /**
   * @return the peer
   */
  public String publicKey() {
    return publicKey;
  }
}
