package org.wavvon.sdk;

/**
 * The identity has no home hub yet, so its device key cannot be published and voice waits. The
 * program names one with {@link Devices#publishHomeHubs(java.util.List)}; nothing is chosen for it.
 */
public class NoHomeHubException extends WavvonException {
  /** Creates the exception. */
  public NoHomeHubException() {
    super("choose a home hub first (Devices.publishHomeHubs): this identity has none");
  }
}
