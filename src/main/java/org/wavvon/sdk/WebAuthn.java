package org.wavvon.sdk;

import com.fasterxml.jackson.databind.JsonNode;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

/**
 * WebAuthn assertion checks for passkey guardians in a peer's recovery evidence: ES256, RS256 and
 * EdDSA over a SubjectPublicKeyInfo DER. A port of Wavvon-server {@code
 * crates/identity/src/webauthn.rs}, pinned by the {@code webauthn_*} vectors.
 */
final class WebAuthn {
  static final int ES256 = -7;
  static final int EDDSA = -8;
  static final int RS256 = -257;

  private WebAuthn() {}

  /** One passkey registered at one home hub, as a policy's public data names it. */
  record Credential(
      String hubPubkey, String rpId, String credentialIdHex, int alg, String publicKeyHex) {
    /** {@code hub_pubkey|rp_id|credential_id_hex|alg|public_key_hex}. */
    String datum() {
      return String.join(
          "|", hubPubkey, rpId, credentialIdHex, Integer.toString(alg), publicKeyHex);
    }

    static Credential parse(String datum) {
      String[] parts = datum.split("\\|", -1);
      if (parts.length != 5) throw new ControlChainException("a passkey datum has five parts");
      int alg;
      try {
        alg = Integer.parseInt(parts[3]);
      } catch (NumberFormatException e) {
        throw new ControlChainException("alg is not an integer", e);
      }
      return new Credential(parts[0], parts[1], parts[2], alg, parts[4]);
    }
  }

  /** The ceremony ran on a page served from rp_id or a subdomain, over https (or http locally). */
  private static boolean originMatchesRp(String origin, String rpId) {
    int sep = origin.indexOf("://");
    if (sep < 0) return false;
    String scheme = origin.substring(0, sep);
    String host = origin.substring(sep + 3).split("/", 2)[0].split(":", 2)[0];
    boolean schemeOk =
        scheme.equals("https") || (scheme.equals("http") && host.equals("localhost"));
    return schemeOk && !rpId.isEmpty() && (host.equals(rpId) || host.endsWith("." + rpId));
  }

  private static String field(JsonNode root, String name) {
    JsonNode v = root == null ? null : root.get(name);
    return v != null && v.isTextual() ? v.asText() : "";
  }

  /**
   * Checks an assertion against one registered credential: the client data names this challenge and
   * a page of the relying party, the authenticator data is for the relying party with the user
   * present, and the signature over authenticatorData || SHA-256(clientDataJSON) verifies.
   *
   * @throws ControlChainException it does not
   */
  static void verifyAssertion(
      Credential cred, byte[] challenge, RecoveryEvidence.Assertion assertion) {
    if (assertion == null || !cred.credentialIdHex().equals(assertion.credentialIdHex())) {
      throw new ControlChainException("assertion is for another credential");
    }
    JsonNode root;
    try {
      root = Json.MAPPER.readTree(assertion.clientDataJson());
    } catch (Exception e) {
      throw new ControlChainException("clientDataJSON is not valid JSON", e);
    }
    if (root == null || !root.isObject()) root = null;
    if (!field(root, "type").equals("webauthn.get")) {
      throw new ControlChainException("clientData type is not webauthn.get");
    }
    byte[] got;
    try {
      got = Base64.getUrlDecoder().decode(field(root, "challenge").replaceAll("=+$", ""));
    } catch (IllegalArgumentException e) {
      throw new ControlChainException("challenge is not base64url", e);
    }
    if (!MessageDigest.isEqual(got, challenge)) {
      throw new ControlChainException("challenge does not match the request");
    }
    if (!originMatchesRp(field(root, "origin"), cred.rpId())) {
      throw new ControlChainException("origin is not the relying party");
    }
    byte[] authData;
    byte[] sig;
    byte[] spki;
    try {
      authData = Bytes.fromHex(assertion.authenticatorDataHex());
      sig = Bytes.fromHex(assertion.signatureHex());
      spki = Bytes.fromHex(cred.publicKeyHex());
    } catch (IllegalArgumentException | NullPointerException e) {
      throw new ControlChainException("assertion fields are not hex", e);
    }
    if (authData.length < 37) throw new ControlChainException("authenticator data is too short");
    if (!Arrays.equals(Arrays.copyOf(authData, 32), Wire.sha256(Bytes.utf8(cred.rpId())))) {
      throw new ControlChainException("rpIdHash is not the relying party's");
    }
    if ((authData[32] & 0x01) == 0) throw new ControlChainException("user presence flag not set");
    byte[] signed = Bytes.concat(authData, Wire.sha256(Bytes.utf8(assertion.clientDataJson())));
    boolean ok;
    try {
      ok =
          switch (cred.alg()) {
            case ES256 -> verifyEs256(spki, signed, sig);
            case RS256 -> check("RSA", "SHA256withRSA", spki, signed, sig);
            case EDDSA -> check("Ed25519", "Ed25519", spki, signed, sig);
            default -> throw new ControlChainException("unsupported algorithm " + cred.alg());
          };
    } catch (GeneralSecurityException e) {
      throw new ControlChainException("public key is not a SubjectPublicKeyInfo", e);
    }
    if (!ok) throw new ControlChainException("the assertion's signature does not verify");
  }

  private static boolean verifyEs256(byte[] spki, byte[] signed, byte[] sig)
      throws GeneralSecurityException {
    PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(spki));
    if (!(key instanceof ECPublicKey ec)
        || ec.getParams().getCurve().getField().getFieldSize() != 256) {
      return false;
    }
    return verify(key, "SHA256withECDSA", signed, sig);
  }

  private static boolean check(String keyAlg, String sigAlg, byte[] spki, byte[] signed, byte[] sig)
      throws GeneralSecurityException {
    PublicKey key = KeyFactory.getInstance(keyAlg).generatePublic(new X509EncodedKeySpec(spki));
    return verify(key, sigAlg, signed, sig);
  }

  private static boolean verify(PublicKey key, String sigAlg, byte[] signed, byte[] sig)
      throws GeneralSecurityException {
    Signature s = Signature.getInstance(sigAlg);
    s.initVerify(key);
    s.update(signed);
    try {
      return s.verify(sig);
    } catch (java.security.SignatureException e) {
      // A malformed signature (bad DER, wrong length) is a signature that does not verify.
      return false;
    }
  }
}
