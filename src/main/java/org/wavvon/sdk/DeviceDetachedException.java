package org.wavvon.sdk;

/**
 * The hubs say this device was detached or retired; its key record is refused. A program, which is
 * its own master, publishes a new device key with {@link Devices#publishDeviceKey()}.
 */
public class DeviceDetachedException extends WavvonException {
  private final String deviceId;

  /**
   * @param deviceId the device
   */
  public DeviceDetachedException(String deviceId) {
    super("device " + deviceId + " was detached");
    this.deviceId = deviceId;
  }

  /**
   * @return the device
   */
  public String deviceId() {
    return deviceId;
  }
}
