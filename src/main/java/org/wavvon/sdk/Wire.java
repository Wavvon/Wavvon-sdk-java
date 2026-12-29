package org.wavvon.sdk;

import java.io.ByteArrayOutputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.function.UnaryOperator;

/**
 * Signing bytes of the identity records (wire-format.md, identity-control.md §8), each pinned by a
 * vector in Wavvon-server's wire-vectors.json, and their checks against a control chain.
 */
final class Wire {
  private static final int MAX_LABEL = 256;

  private Wire() {}

  /** A little-endian byte builder: u32 lengths, u64 integers, length-prefixed UTF-8 strings. */
  static final class Buf {
    private final ByteArrayOutputStream o = new ByteArrayOutputStream();

    Buf u8(int v) {
      o.write(v);
      return this;
    }

    Buf u32(long v) {
      for (int i = 0; i < 4; i++) o.write((int) (v >>> (8 * i)));
      return this;
    }

    Buf u64(long v) {
      o.writeBytes(Bytes.u64le(v));
      return this;
    }

    Buf str(String s) {
      byte[] b = Bytes.utf8(s);
      u32(b.length);
      o.writeBytes(b);
      return this;
    }

    Buf strs(Collection<String> items) {
      u32(items.size());
      for (String s : items) str(s);
      return this;
    }

    /** Sorted by UTF-8 bytes, as Rust sorts strings. */
    Buf sortedStrs(Collection<String> items) {
      return strs(sortedUtf8(items));
    }

    byte[] bytes() {
      return o.toByteArray();
    }
  }

  static Buf tag(String tag) {
    Buf b = new Buf();
    b.o.writeBytes(Bytes.utf8(tag + "\0"));
    return b;
  }

  static List<String> sortedUtf8(Collection<String> items) {
    List<String> l = new ArrayList<>(items);
    l.sort((a, b) -> Arrays.compareUnsigned(Bytes.utf8(a), Bytes.utf8(b)));
    return l;
  }

  static byte[] sha256(byte[] data) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(data);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * How chained and carried records are named: hex SHA-256 of the signing bytes and the 64
   * signature bytes.
   *
   * @throws IllegalArgumentException the signature is not hex
   */
  static String signedRecordHash(byte[] signingBytes, String signatureHex) {
    if (signatureHex == null) throw new IllegalArgumentException("no signature");
    return Bytes.toHex(sha256(Bytes.concat(signingBytes, Bytes.fromHex(signatureHex))));
  }

  static boolean verifyHex(String publicKeyHex, byte[] message, String signatureHex) {
    if (signatureHex == null) return false;
    byte[] sig;
    try {
      sig = Bytes.fromHex(signatureHex);
    } catch (IllegalArgumentException e) {
      return false;
    }
    return Identity.verify(publicKeyHex, message, sig);
  }

  private static boolean lowerHex(String s, int length) {
    if (s == null || s.length() != length) return false;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (!(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f')) return false;
    }
    return true;
  }

  /** 64 lowercase hex characters. */
  static boolean isPubkeyHex(String s) {
    return lowerHex(s, 64);
  }

  /** A device id is 16 random bytes as 32 lowercase hex characters. */
  static boolean isDeviceId(String s) {
    return lowerHex(s, 32);
  }

  /** What the controller of era {@code control_seq} signs to link a device subkey (v2). */
  static byte[] certSigningBytes(SubkeyCert c) {
    Buf o =
        tag("wavvon/subkey-cert/v2")
            .str(c.identityId())
            .u64(c.controlSeq())
            .str(c.subkeyPubkey())
            .str(c.deviceLabel())
            .u64(c.issuedAt());
    if (c.notAfter() != null) {
      o.u8(1).u64(c.notAfter());
    } else {
      o.u8(0);
    }
    return o.strs(c.fallbackHubs()).bytes();
  }

  /** What a device's subkey signs to publish its X25519 key (device-dh-key/v1). */
  static byte[] deviceKeySigningBytes(
      String identityId,
      String deviceId,
      String signer,
      String dhPubkeyHex,
      String label,
      long issuedAt) {
    return tag("wavvon/device-dh-key/v1")
        .str(identityId)
        .str(deviceId)
        .str(signer)
        .str(dhPubkeyHex)
        .str(label)
        .u64(issuedAt)
        .bytes();
  }

  /** The home hub list's signing input (home-hub-list/v2). */
  static byte[] homeHubListSigningBytes(
      String identityId, long controlSeq, List<String> hubs, long issuedAt, long sequence) {
    return tag("wavvon/home-hub-list/v2")
        .str(identityId)
        .u64(controlSeq)
        .strs(hubs)
        .u64(issuedAt)
        .u64(sequence)
        .bytes();
  }

  static byte[] homeHubListSigningBytes(HomeHubList l) {
    return homeHubListSigningBytes(
        l.identityId(), l.controlSeq(), l.hubs(), l.issuedAt(), l.sequence());
  }

  /** The hash a control record carries to keep a home hub list alive. */
  static String homeHubListHash(HomeHubList l) {
    return signedRecordHash(homeHubListSigningBytes(l), l.signature());
  }

  static SubkeyCert buildCert(
      UnaryOperator<byte[]> controller,
      String identityId,
      long controlSeq,
      String subkey,
      String label,
      long issuedAt) {
    SubkeyCert unsigned =
        new SubkeyCert(identityId, controlSeq, subkey, label, issuedAt, null, List.of(), "");
    String signature = Bytes.toHex(controller.apply(certSigningBytes(unsigned)));
    return new SubkeyCert(
        identityId, controlSeq, subkey, label, issuedAt, null, List.of(), signature);
  }

  static DeviceKeyRecord buildDeviceKeyRecord(
      Identity device,
      SubkeyCert cert,
      String deviceId,
      String dhPubkeyHex,
      String label,
      long issuedAt) {
    byte[] bytes =
        deviceKeySigningBytes(
            cert.identityId(), deviceId, device.publicKey(), dhPubkeyHex, label, issuedAt);
    return new DeviceKeyRecord(
        cert.identityId(),
        deviceId,
        device.publicKey(),
        dhPubkeyHex,
        label,
        issuedAt,
        cert,
        Bytes.toHex(device.sign(bytes)));
  }

  static HomeHubList buildHomeHubList(
      UnaryOperator<byte[]> controller,
      String identityId,
      long controlSeq,
      List<String> hubs,
      long issuedAt,
      long sequence) {
    return new HomeHubList(
        identityId,
        controlSeq,
        hubs,
        issuedAt,
        sequence,
        Bytes.toHex(
            controller.apply(
                homeHubListSigningBytes(identityId, controlSeq, hubs, issuedAt, sequence))));
  }

  /**
   * The record's shape, its cert against the chain (signature and era), the record against the
   * cert's subkey and, with {@code now}, the cert's expiry. A revocation of the subkey is the
   * caller's to apply.
   */
  static boolean verifyDeviceKeyRecord(DeviceKeyRecord r, ControlChain chain, Long now) {
    if (r == null || chain == null || r.signerCert() == null || r.dhPubkeyHex() == null) {
      return false;
    }
    SubkeyCert cert = r.signerCert();
    if (!isDeviceId(r.deviceId())
        || !isPubkeyHex(r.dhPubkeyHex())
        || r.label() == null
        || Bytes.utf8(r.label()).length > MAX_LABEL) {
      return false;
    }
    if (!java.util.Objects.equals(cert.identityId(), r.identityId())
        || !java.util.Objects.equals(cert.subkeyPubkey(), r.signerPubkey())) {
      return false;
    }
    if (!chain.identityId().equals(r.identityId()) || !chain.certIsLive(cert)) return false;
    if (now != null && cert.notAfter() != null && Long.compareUnsigned(now, cert.notAfter()) >= 0) {
      return false;
    }
    return verifyHex(
        r.signerPubkey(),
        deviceKeySigningBytes(
            r.identityId(),
            r.deviceId(),
            r.signerPubkey(),
            r.dhPubkeyHex(),
            r.label(),
            r.issuedAt()),
        r.signature());
  }

  /** Signed by the controller of its era and live at the chain's head. */
  static boolean verifyHomeHubList(HomeHubList l, ControlChain chain) {
    if (l == null
        || l.hubs() == null
        || chain == null
        || !chain.identityId().equals(l.identityId())) {
      return false;
    }
    try {
      return chain.signedRecordIsLive(l.controlSeq(), homeHubListSigningBytes(l), l.signature());
    } catch (IllegalArgumentException | NullPointerException e) {
      return false;
    }
  }
}
