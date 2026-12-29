package org.wavvon.sdk;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import java.util.ArrayList;
import java.util.List;

/**
 * A poll's options, as the generated {@code Poll} and {@code PollDetail} carry them. A hub sends
 * them as a list; a hub before 0.13 sent the same list JSON-encoded as a string
 * (Wavvon-server#718). Both read the same here.
 */
public final class PollOptions {
  private static final ObjectMapper PLAIN = new ObjectMapper();

  /** One option of a poll. */
  public record Option(String id, String text) {}

  private final ArrayNode list;

  private PollOptions(ArrayNode list) {
    this.list = list;
  }

  /**
   * Reads the options in either shape.
   *
   * @param node the {@code options} value as the hub sent it
   * @return the options
   * @throws IllegalArgumentException when it is neither a list nor a string holding one
   */
  @JsonCreator
  public static PollOptions of(JsonNode node) {
    JsonNode value = node;
    if (node != null && node.isTextual()) {
      try {
        value = PLAIN.readTree(node.asText());
      } catch (JsonProcessingException e) {
        throw new IllegalArgumentException("poll options: a string that is not JSON", e);
      }
    }
    if (value == null || !value.isArray()) {
      throw new IllegalArgumentException("poll options: neither a list nor a string");
    }
    return new PollOptions((ArrayNode) value);
  }

  /**
   * The options in order.
   *
   * @return the options
   */
  public List<Option> options() {
    List<Option> out = new ArrayList<>();
    for (JsonNode o : list) {
      out.add(new Option(o.path("id").asText(), o.path("text").asText()));
    }
    return out;
  }

  /**
   * The list as it goes on the wire.
   *
   * @return the list
   */
  @JsonValue
  public JsonNode toJson() {
    return list;
  }

  /**
   * Required by the generated models' query-string support; options never travel in a query.
   *
   * @param prefix the key prefix the generated model passes
   * @return an empty string
   */
  public String toUrlQueryString(String prefix) {
    return "";
  }
}
