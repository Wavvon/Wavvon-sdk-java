package org.wavvon.sdk;

/**
 * A declared need as {@code GET /me/app} reports it back.
 *
 * @param permission the permission id
 * @param channelId the channel it is limited to; null for hub-wide
 * @param channelName that channel's name; null for hub-wide
 * @param held whether the program's roles already give it this permission (in that channel, when
 *     one is named)
 */
public record AppNeedStatus(
    String permission, String channelId, String channelName, boolean held) {}
