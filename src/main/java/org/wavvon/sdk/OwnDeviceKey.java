package org.wavvon.sdk;

/**
 * This install's device: its id and X25519 public key.
 *
 * @param deviceId 16 random bytes, hex
 * @param dhPubkeyHex the X25519 public key voice keys are wrapped to, hex
 * @param label the device's name
 */
public record OwnDeviceKey(String deviceId, String dhPubkeyHex, String label) {}
