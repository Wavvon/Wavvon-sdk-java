package org.wavvon.sdk;

/**
 * Something the device layer noticed about an identity ({@link Devices#onChange}). Switch on the
 * record type.
 */
public sealed interface DeviceEvent
    permits DeviceEvent.IdentityChanged,
        DeviceEvent.ControlBehind,
        DeviceEvent.IdentityConflict,
        DeviceEvent.DeviceKeyChanged {

  /**
   * An identity's master changed: a transfer or a recovery was adopted past the pin.
   *
   * @param identityId the identity
   * @param own whether it is this program's own
   * @param kind {@link ControlKind#TRANSFER} or {@link ControlKind#RECOVERY}
   * @param sequence the record's sequence
   * @param vouchedBy for a recovery, the hub that vouched for it; empty otherwise
   */
  record IdentityChanged(
      String identityId, boolean own, String kind, long sequence, String vouchedBy)
      implements DeviceEvent {}

  /**
   * A hub served a chain below the pin, or a fork that loses: it is ignored and the pin stays.
   *
   * @param identityId the identity
   * @param hubUrl the hub that served it
   * @param pinnedSequence the sequence pinned
   * @param servedSequence the sequence served
   */
  record ControlBehind(String identityId, String hubUrl, long pinnedSequence, long servedSequence)
      implements DeviceEvent {}

  /**
   * Two transfers extend the same head of an identity; it is refused until {@link
   * Devices#acceptIdentityHead(String)}.
   *
   * @param identityId the identity
   * @param pinnedHead the record hash pinned
   * @param fetchedHead the competing record hash
   */
  record IdentityConflict(String identityId, String pinnedHead, String fetchedHead)
      implements DeviceEvent {}

  /**
   * A known device presented another key than the one pinned; it is refused until {@link
   * Devices#acceptDeviceKey(String, String)}.
   *
   * @param identityId the identity
   * @param deviceId the device
   * @param label its name
   * @param pinned the key pinned, hex
   * @param presented the key presented now, hex
   */
  record DeviceKeyChanged(
      String identityId, String deviceId, String label, String pinned, String presented)
      implements DeviceEvent {}
}
