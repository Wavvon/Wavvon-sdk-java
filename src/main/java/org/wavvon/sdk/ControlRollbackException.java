package org.wavvon.sdk;

/**
 * A hub served a control chain whose head is below the one already seen: it is behind, or hiding
 * newer records. The chain is refused and the pin stays.
 */
public class ControlRollbackException extends WavvonException {
  private final String identityId;
  private final long pinnedSequence;
  private final long servedSequence;
  private final String hubUrl;

  /**
   * @param identityId the identity
   * @param pinnedSequence the sequence already seen
   * @param servedSequence the sequence the hub served
   * @param hubUrl the hub that served it; empty for this client's hub
   */
  public ControlRollbackException(
      String identityId, long pinnedSequence, long servedSequence, String hubUrl) {
    super(
        (hubUrl == null || hubUrl.isEmpty() ? "a hub" : hubUrl)
            + " served control sequence "
            + servedSequence
            + " for "
            + identityId
            + ", below the "
            + pinnedSequence
            + " already seen");
    this.identityId = identityId;
    this.pinnedSequence = pinnedSequence;
    this.servedSequence = servedSequence;
    this.hubUrl = hubUrl == null ? "" : hubUrl;
  }

  /**
   * @return the identity
   */
  public String identityId() {
    return identityId;
  }

  /**
   * @return the sequence already seen
   */
  public long pinnedSequence() {
    return pinnedSequence;
  }

  /**
   * @return the sequence the hub served
   */
  public long servedSequence() {
    return servedSequence;
  }

  /**
   * @return the hub that served it; empty for this client's hub
   */
  public String hubUrl() {
    return hubUrl;
  }
}
