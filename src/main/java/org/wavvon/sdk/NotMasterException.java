package org.wavvon.sdk;

/** Only the master device signs the home hub list, and this device is not the master. */
public class NotMasterException extends WavvonException {
  private final String what;

  /**
   * @param what what was asked
   */
  public NotMasterException(String what) {
    super("only the master device can " + what);
    this.what = what;
  }

  /**
   * @return what was asked
   */
  public String what() {
    return what;
  }
}
