package de.onlineberatung.mail;

import java.util.Locale;

/**
 * The colour rule the OTP mail shares with ORISO-UserService's {@code EmailColors}: a tenant's
 * {@code theming.primaryColor} is used as configured unless it is not a hex colour or is too pale
 * to carry a brand (HCT chroma below {@value #TOO_PALE_CHROMA}, the web app's {@code
 * TOO_PALE_CHROMA}). Mail, web app and UserService therefore reject the same seeds.
 *
 * <p>Only the parts the OTP mail needs; it has no button, so no label colour is derived here.
 */
public final class EmailColors {

  static final double TOO_PALE_CHROMA = 12;

  private EmailColors() {}

  /**
   * A lower-case {@code #rrggbb} literal, accepting the {@code #rgb} short form, or {@code null}.
   * Nothing else may reach a {@code style} attribute.
   */
  public static String normalize(String color) {
    if (color == null || color.isBlank()) {
      return null;
    }
    String value = color.trim().toLowerCase(Locale.ROOT);
    if (!value.startsWith("#")) {
      value = "#" + value;
    }
    if (value.matches("^#[0-9a-f]{3}$")) {
      return "#"
          + value.charAt(1)
          + value.charAt(1)
          + value.charAt(2)
          + value.charAt(2)
          + value.charAt(3)
          + value.charAt(3);
    }
    return value.matches("^#[0-9a-f]{6}$") ? value : null;
  }

  /** The usable brand colour, or {@code null} when it is not a hex colour or too pale. */
  public static String usablePrimary(String color) {
    String normalized = normalize(color);
    if (normalized == null || Hct.fromHex(normalized).chroma() < TOO_PALE_CHROMA) {
      return null;
    }
    return normalized;
  }
}
