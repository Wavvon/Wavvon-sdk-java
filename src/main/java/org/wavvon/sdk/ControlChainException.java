package org.wavvon.sdk;

/**
 * A control chain that does not verify, or a record that does not extend it (identity-control.md
 * §4-6).
 */
public class ControlChainException extends WavvonException {
  private final String detail;

  /**
   * @param detail what does not verify
   */
  public ControlChainException(String detail) {
    this(detail, null);
  }

  /**
   * @param detail what does not verify
   * @param cause the failure behind it, or null
   */
  public ControlChainException(String detail, Throwable cause) {
    super("control chain: " + detail, cause);
    this.detail = detail;
  }

  /**
   * @return what does not verify
   */
  public String detail() {
    return detail;
  }
}
