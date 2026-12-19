package org.wavvon.sdk;

/**
 * A device's X25519 key, signed by its subkey (wire-format.md, DeviceKeyRecord, tag {@code
 * wavvon/device-dh-key/v1}). Voice keys are wrapped to it.
 *
 * @param identityId the identity the device belongs to
 * @param deviceId 16 random bytes, 32 lowercase hex characters
 * @param signerPubkey the subkey that signed the record; {@code signerCert} links it to the
 *     identity
 * @param dhPubkeyHex the device's X25519 public key, lowercase hex
 * @param label the device's name
 * @param issuedAt Unix seconds
 * @param signerCert the signer's cert
 * @param signature the subkey's Ed25519 signature, hex
 */
public record DeviceKeyRecord(
    String identityId,
    String deviceId,
    String signerPubkey,
    String dhPubkeyHex,
    String label,
    long issuedAt,
    SubkeyCert signerCert,
    String signature) {}
