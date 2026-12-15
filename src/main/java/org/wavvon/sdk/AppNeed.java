package org.wavvon.sdk;

/**
 * One permission a program says it needs to run, in {@code PUT /me/app/profile}. A declaration
 * only: it grants nothing, it shows an admin what is missing.
 *
 * @param permission an id from {@code GET /permissions}, e.g. {@code messages.send}
 * @param channelId the channel the need is limited to; null for hub-wide. Only a permission with a
 *     channel dimension ({@code scope: hub_and_channel}) may name one
 */
public record AppNeed(String permission, String channelId) {
  /**
   * @param permission the permission id
   * @return a hub-wide need
   */
  public static AppNeed of(String permission) {
    return new AppNeed(permission, null);
  }

  /**
   * @param permission the permission id
   * @param channelId the channel
   * @return a need in that channel only
   */
  public static AppNeed in(String permission, String channelId) {
    return new AppNeed(permission, channelId);
  }
}
