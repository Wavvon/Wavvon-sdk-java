package org.wavvon.sdk;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.security.spec.XECPrivateKeySpec;
import java.util.Arrays;
import javax.crypto.KeyAgreement;

/** X25519 from the JDK (XDH). The JDK clamps the scalar itself, as RFC 7748 does. */
final class X25519 {
  // DER prefix of an X.509 SubjectPublicKeyInfo for X25519; the raw key follows.
  private static final byte[] PREFIX = Bytes.fromHex("302a300506032b656e032100");
  private static final byte[] BASE = new byte[32];

  static {
    BASE[0] = 9;
  }

  private X25519() {}

  /**
   * @throws GeneralSecurityException the scalar is not 32 bytes
   */
  static PrivateKey privateKey(byte[] scalar) throws GeneralSecurityException {
    if (scalar.length != 32) throw new GeneralSecurityException("an X25519 scalar is 32 bytes");
    return KeyFactory.getInstance("X25519")
        .generatePrivate(new XECPrivateKeySpec(NamedParameterSpec.X25519, scalar.clone()));
  }

  static byte[] publicKey(PrivateKey own) throws GeneralSecurityException {
    return agree(own, BASE);
  }

  /**
   * @throws GeneralSecurityException the peer key is malformed or of low order
   */
  static byte[] agree(PrivateKey own, byte[] peer) throws GeneralSecurityException {
    if (peer.length != 32) throw new GeneralSecurityException("not an X25519 public key");
    KeyAgreement ka = KeyAgreement.getInstance("X25519");
    ka.init(own);
    ka.doPhase(
        KeyFactory.getInstance("X25519")
            .generatePublic(new X509EncodedKeySpec(Bytes.concat(PREFIX, peer))),
        true);
    byte[] shared = ka.generateSecret();
    boolean zero = true;
    for (byte b : shared) zero &= b == 0;
    if (zero) throw new GeneralSecurityException("low-order X25519 key");
    return shared;
  }

  /** HKDF-SHA256 over X25519(own, peer); the shared secret is wiped. */
  static byte[] derive(PrivateKey own, byte[] peer, byte[] salt, byte[] info)
      throws GeneralSecurityException {
    byte[] shared = agree(own, peer);
    try {
      return Webhooks.hkdfSha256(shared, salt, info, 32);
    } finally {
      Arrays.fill(shared, (byte) 0);
    }
  }
}
