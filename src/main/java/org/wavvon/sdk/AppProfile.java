package org.wavvon.sdk;

import java.util.List;

/**
 * The body of {@code PUT /me/app/profile}. Null fields are left out.
 *
 * @param name required
 * @param avatarUrl optional
 * @param description optional
 * @param webhookUrl https only (unless the hub allows private webhooks); receives slash commands
 *     and component interactions
 * @param homepageUrl optional
 * @param miniAppUrl optional; the mini-app players open
 * @param requiresCamera optional
 * @param game optional
 * @param needs the permissions the program needs to run, so an admin sees what is missing; grants
 *     nothing. Null keeps the stored list, an empty list clears it. Left out on a hub without
 *     {@code apps.needs}
 */
public record AppProfile(
    String name,
    String avatarUrl,
    String description,
    String webhookUrl,
    String homepageUrl,
    String miniAppUrl,
    Boolean requiresCamera,
    GameLaunchCard game,
    List<AppNeed> needs) {

  /**
   * @param name the app's name
   * @return a profile with only a name
   */
  public static AppProfile named(String name) {
    return new AppProfile(name, null, null, null, null, null, null, null, null);
  }

  /**
   * @param url where the hub POSTs dispatches
   * @return a copy with {@code webhookUrl} replaced
   */
  public AppProfile withWebhookUrl(String url) {
    return new AppProfile(
        name, avatarUrl, description, url, homepageUrl, miniAppUrl, requiresCamera, game, needs);
  }

  /**
   * @param text the description
   * @return a copy with {@code description} replaced
   */
  public AppProfile withDescription(String text) {
    return new AppProfile(
        name, avatarUrl, text, webhookUrl, homepageUrl, miniAppUrl, requiresCamera, game, needs);
  }

  /**
   * @param url the avatar
   * @return a copy with {@code avatarUrl} replaced
   */
  public AppProfile withAvatarUrl(String url) {
    return new AppProfile(
        name, url, description, webhookUrl, homepageUrl, miniAppUrl, requiresCamera, game, needs);
  }

  /**
   * @param url the mini-app's URL
   * @param camera whether it needs the camera
   * @return a copy with the mini-app replaced
   */
  public AppProfile withMiniApp(String url, boolean camera) {
    return new AppProfile(
        name, avatarUrl, description, webhookUrl, homepageUrl, url, camera, game, needs);
  }

  /**
   * @param card the game card
   * @return a copy with {@code game} replaced
   */
  public AppProfile withGame(GameLaunchCard card) {
    return new AppProfile(
        name,
        avatarUrl,
        description,
        webhookUrl,
        homepageUrl,
        miniAppUrl,
        requiresCamera,
        card,
        needs);
  }

  /**
   * @param list the declared needs; null keeps what the hub has stored, an empty list clears it
   * @return a copy with {@code needs} replaced
   */
  public AppProfile withNeeds(List<AppNeed> list) {
    return new AppProfile(
        name,
        avatarUrl,
        description,
        webhookUrl,
        homepageUrl,
        miniAppUrl,
        requiresCamera,
        game,
        list == null ? null : List.copyOf(list));
  }
}
