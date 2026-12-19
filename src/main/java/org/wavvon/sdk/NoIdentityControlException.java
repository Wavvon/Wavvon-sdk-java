package org.wavvon.sdk;

/**
 * The call needs a program identity ({@link ProgramIdentity}) and the client signs in with a bare
 * key ({@link Identity#fromSeed(String)}). Voice is one such call.
 */
public class NoIdentityControlException extends WavvonException {
  /** Creates the exception. */
  public NoIdentityControlException() {
    super(
        "this needs a program identity (ProgramIdentity.create or ProgramIdentity.load), not a"
            + " bare key");
  }
}
