package org.wavvon.sdk;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.NamedParameterSpec;
import java.util.Arrays;

/** An Ed25519 key from a 32-byte seed, JDK only. The seed is kept for the key file. */
final class Ed25519Key {
  private static final SecureRandom RANDOM = new SecureRandom();

  private final byte[] seed;
  private final PrivateKey key;
  private final String publicHex;

  Ed25519Key(byte[] seed) {
    if (seed == null || seed.length != 32) {
      throw new IllegalArgumentException("an Ed25519 seed is 32 bytes");
    }
    this.seed = seed.clone();
    try {
      key =
          KeyFactory.getInstance("Ed25519")
              .generatePrivate(new EdECPrivateKeySpec(NamedParameterSpec.ED25519, seed.clone()));
      // The JDK derives a public key only while generating a pair; hand it the seed as its
      // randomness so it derives ours.
      KeyPairGenerator gen = KeyPairGenerator.getInstance("Ed25519");
      gen.initialize(NamedParameterSpec.ED25519, new FixedRandom(seed));
      byte[] der = gen.generateKeyPair().getPublic().getEncoded();
      publicHex = Bytes.toHex(Arrays.copyOfRange(der, der.length - 32, der.length));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("this JDK has no Ed25519", e);
    }
  }

  static Ed25519Key random() {
    byte[] seed = new byte[32];
    RANDOM.nextBytes(seed);
    try {
      return new Ed25519Key(seed);
    } finally {
      Arrays.fill(seed, (byte) 0);
    }
  }

  String publicHex() {
    return publicHex;
  }

  String seedHex() {
    return Bytes.toHex(seed);
  }

  byte[] sign(byte[] message) {
    try {
      Signature s = Signature.getInstance("Ed25519");
      s.initSign(key);
      s.update(message);
      return s.sign();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  private static final class FixedRandom extends SecureRandom {
    private final byte[] bytes;

    FixedRandom(byte[] bytes) {
      this.bytes = bytes.clone();
    }

    @Override
    public void nextBytes(byte[] out) {
      if (out.length != bytes.length) throw new IllegalStateException("unexpected key size");
      System.arraycopy(bytes, 0, out, 0, out.length);
    }
  }
}
