package org.wavvon.sdk;

/** A bare Ed25519 key that signs in as itself. */
final class SeedIdentity extends Identity {
  private final Ed25519Key key;

  SeedIdentity(Ed25519Key key) {
    this.key = key;
  }

  @Override
  public String publicKey() {
    return key.publicHex();
  }

  @Override
  public byte[] sign(byte[] message) {
    return key.sign(message);
  }
}
