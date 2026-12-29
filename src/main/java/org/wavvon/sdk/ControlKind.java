package org.wavvon.sdk;

/** The kinds of control record ({@link ControlRecord#kind()}). */
public final class ControlKind {
  /** Record 0, signed by the genesis key. */
  public static final String GENESIS = "genesis";

  /** The master role handed to another device, signed by the outgoing controller. */
  public static final String TRANSFER = "transfer";

  /** A recovery, signed by the incoming controller and carrying its evidence. */
  public static final String RECOVERY = "recovery";

  private ControlKind() {}
}
