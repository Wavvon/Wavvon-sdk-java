package org.wavvon.sdk;

import java.util.List;

/**
 * This identity's app profile and slash commands, {@code GET /me/app}.
 *
 * @param pubkey the program's key
 * @param name its name
 * @param avatarUrl null when unset
 * @param description null when unset
 * @param webhookUrl null when unset
 * @param homepageUrl null when unset
 * @param commands the registered slash commands
 * @param needs the declared permission needs in declaration order, each with whether it is held;
 *     null on a hub without the {@code apps.needs} capability
 */
public record AppRegistration(
    String pubkey,
    String name,
    String avatarUrl,
    String description,
    String webhookUrl,
    String homepageUrl,
    List<AppCommand> commands,
    List<AppNeedStatus> needs) {
  /**
   * Normalises a missing command list to an empty one; {@code needs} stays null when absent.
   *
   * @param pubkey the program's key
   * @param name its name
   * @param avatarUrl may be null
   * @param description may be null
   * @param webhookUrl may be null
   * @param homepageUrl may be null
   * @param commands may be null
   * @param needs may be null
   */
  public AppRegistration {
    commands = commands == null ? List.of() : List.copyOf(commands);
    needs = needs == null ? null : List.copyOf(needs);
  }
}
