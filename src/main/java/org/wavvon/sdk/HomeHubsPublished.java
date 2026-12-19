package org.wavvon.sdk;

import java.util.List;
import java.util.Map;

/**
 * What {@link Devices#publishHomeHubs(List)} did.
 *
 * @param list the signed list
 * @param accepted the hubs that took it
 * @param failed the hubs that refused it or could not be reached, with why
 */
public record HomeHubsPublished(
    HomeHubList list, List<String> accepted, Map<String, RuntimeException> failed) {}
