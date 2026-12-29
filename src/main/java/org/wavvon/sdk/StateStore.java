package org.wavvon.sdk;

import java.util.concurrent.ConcurrentHashMap;

/**
 * Where the device layer ({@link Devices}) keeps its state: this install's device key (a secret),
 * the control chains pinned for peers and the device keys pinned for their devices. The default
 * keeps them in memory for the life of the client; a program that wants them across restarts passes
 * its own to {@link WavvonClient.Builder#stateStore(StateStore)}, and keeps it as private as any
 * private key.
 */
public interface StateStore {
  /**
   * @param key the entry
   * @return the value stored under it, or null
   */
  String get(String key);

  /**
   * Stores a value, replacing any.
   *
   * @param key the entry
   * @param value the value
   */
  void set(String key, String value);

  /**
   * Removes an entry; nothing happens when it is absent.
   *
   * @param key the entry
   */
  void delete(String key);

  /**
   * @return a store that keeps everything in memory
   */
  static StateStore inMemory() {
    ConcurrentHashMap<String, String> values = new ConcurrentHashMap<>();
    return new StateStore() {
      @Override
      public String get(String key) {
        return values.get(key);
      }

      @Override
      public void set(String key, String value) {
        values.put(key, value);
      }

      @Override
      public void delete(String key) {
        values.remove(key);
      }
    };
  }
}
