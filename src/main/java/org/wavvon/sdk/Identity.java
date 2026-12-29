package org.wavvon.sdk;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;

/**
 * What a program signs in with: a bare key ({@link #fromSeed(String)}) or a program identity
 * ({@link ProgramIdentity}). Private keys never leave the object; only signatures and public keys
 * do.
 */
public abstract sealed class Identity permits SeedIdentity, ProgramIdentity {
  // DER prefix of an X.509 SubjectPublicKeyInfo for Ed25519; the raw key follows.
  private static final byte[] X509_PREFIX = Bytes.fromHex("302a300506032b6570032100");

  Identity() {}

  /**
   * @return the key that signs in, lowercase hex
   */
  public abstract String publicKey();

  /**
   * Signs a message.
   *
   * @param message the bytes to sign
   * @return the 64-byte Ed25519 signature
   */
  public abstract byte[] sign(byte[] message);

  /**
   * A bare key from a 32-byte Ed25519 seed the operator keeps in a file or environment variable. It
   * signs in as itself and has no identity behind it: no devices, no home hub, no voice keys. A
   * program that joins voice holds a {@link ProgramIdentity} instead.
   *
   * @param seedHex the seed as 64 hex characters
   * @return the bare key
   * @throws IllegalArgumentException the text is not 32 bytes of hex
   */
  public static Identity fromSeed(String seedHex) {
    return new SeedIdentity(new Ed25519Key(Bytes.fromHex(seedHex.trim())));
  }

  /**
   * A bare key from a 32-byte Ed25519 seed; see {@link #fromSeed(String)}.
   *
   * @param seed the seed bytes; copied
   * @return the bare key
   * @throws IllegalArgumentException the seed is not 32 bytes
   */
  public static Identity fromSeed(byte[] seed) {
    return new SeedIdentity(new Ed25519Key(seed));
  }

  /**
   * Verifies an Ed25519 signature. A malformed key or signature verifies as false.
   *
   * @param publicKeyHex the signer's public key, hex
   * @param message the signed bytes
   * @param signature the signature
   * @return whether the signature is valid
   */
  public static boolean verify(String publicKeyHex, byte[] message, byte[] signature) {
    if (publicKeyHex == null || message == null || signature == null) return false;
    try {
      byte[] raw = Bytes.fromHex(publicKeyHex);
      if (raw.length != 32 || signature.length != 64) return false;
      Signature s = Signature.getInstance("Ed25519");
      s.initVerify(
          KeyFactory.getInstance("Ed25519")
              .generatePublic(new X509EncodedKeySpec(Bytes.concat(X509_PREFIX, raw))));
      s.update(message);
      return s.verify(signature);
    } catch (GeneralSecurityException | IllegalArgumentException e) {
      return false;
    }
  }
}
