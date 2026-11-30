package de.onlineberatung.mail;

import java.util.Locale;

/**
 * The colour rule the OTP mail shares with ORISO-UserService's {@code EmailColors}: a tenant's
 * {@code theming.primaryColor} is used as configured unless it is not a hex colour or is too pale
 * to carry a brand (HCT chroma below {@value #TOO_PALE_CHROMA}, the web app's {@code
 * TOO_PALE_CHROMA}). Mail, web app and UserService therefore reject the same seeds.
 *
 * <p>{@link #onPrimary(String)} is the button label on the brand colour, derived exactly as
 * UserService and the web app do: white if the colour reaches 4.5:1 against white, otherwise the
 * same-hue dark tone 10. Only the parts Keycloak's mails need are copied.
 */
public final class EmailColors {

  static final double TOO_PALE_CHROMA = 12;

  static final String WHITE = "#ffffff";

  /** WCAG AA for normal text; the web app's {@code CONTRAST_AA}. */
  static final double AA_NORMAL_TEXT = 4.5d;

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

  /**
   * Label colour on a button filled with {@code primary}: white if the colour reaches 4.5:1 against
   * white, otherwise tone 10 of the same hue and chroma (the web app's {@code --m3-on-primary}).
   */
  public static String onPrimary(String primary) {
    String normalized = normalize(primary);
    if (normalized == null) {
      throw new IllegalArgumentException("A #rrggbb colour is required");
    }
    Hct hct = Hct.fromHex(normalized);
    return Hct.ratioOfTones(100, hct.tone()) >= AA_NORMAL_TEXT ? WHITE : hct.toneHex(10);
  }

  /** WCAG 2.x contrast ratio between two opaque colours; always {@code >= 1.0}. */
  public static double contrastRatio(String first, String second) {
    double a = relativeLuminance(first);
    double b = relativeLuminance(second);
    return (Math.max(a, b) + 0.05d) / (Math.min(a, b) + 0.05d);
  }

  private static double relativeLuminance(String color) {
    String normalized = normalize(color);
    if (normalized == null) {
      return 0d;
    }
    double r = channel(Integer.parseInt(normalized.substring(1, 3), 16));
    double g = channel(Integer.parseInt(normalized.substring(3, 5), 16));
    double b = channel(Integer.parseInt(normalized.substring(5, 7), 16));
    return 0.2126d * r + 0.7152d * g + 0.0722d * b;
  }

  private static double channel(int component) {
    double value = component / 255d;
    return value <= 0.03928d ? value / 12.92d : Math.pow((value + 0.055d) / 1.055d, 2.4d);
  }
}
