package org.wavvon.sdk;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;
import org.wavvon.sdk.generated.model.Poll;

class PollOptionsTest {
  private static String poll(String options) {
    return "{\"id\":\"p\",\"channel_id\":\"c\",\"creator_pubkey\":\"k\",\"question\":\"q\","
        + "\"options\":"
        + options
        + ",\"ends_at\":null,\"max_choices\":1,\"created_at\":1}";
  }

  @Test
  void anOlderHubsStringAndANewerHubsListReadTheSame() throws Exception {
    String list = "[{\"id\":\"a\",\"text\":\"A\"}]";
    Poll fresh = Json.MAPPER.readValue(poll(list), Poll.class);
    Poll old = Json.MAPPER.readValue(poll(Json.MAPPER.writeValueAsString(list)), Poll.class);
    assertEquals(fresh.getOptions().options(), old.getOptions().options());
    assertEquals(new PollOptions.Option("a", "A"), fresh.getOptions().options().get(0));
    assertEquals(list, Json.MAPPER.writeValueAsString(old.getOptions()));
  }
}
