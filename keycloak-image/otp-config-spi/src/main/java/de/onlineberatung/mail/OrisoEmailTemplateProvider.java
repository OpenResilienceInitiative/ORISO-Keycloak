package de.onlineberatung.mail;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import org.keycloak.email.EmailException;
import org.keycloak.email.freemarker.FreeMarkerEmailTemplateProvider;
import org.keycloak.models.KeycloakSession;

/**
 * Keycloak's FreeMarker e-mail provider plus the recipient's brand colour (ORISO-UserService#1809),
 * so every Keycloak mail — the OTP mail and Keycloak's own flows such as password reset — takes
 * the Träger's colour, else the platform's, else the theme default (neutral black).
 *
 * <p>Adds to every template model, unless the caller already set them:
 *
 * <ul>
 *   <li>{@value #BRAND_COLOR}: the usable {@code #rrggbb} brand colour (bar and button fill);
 *   <li>{@value #BRAND_LABEL_COLOR}: the button label on it, {@link EmailColors#onPrimary}.
 * </ul>
 *
 * <p>Both are absent when nothing usable was found; the template then keeps its theme defaults.
 * Resolving never throws, so branding can never stop a mail.
 */
public class OrisoEmailTemplateProvider extends FreeMarkerEmailTemplateProvider {

  public static final String BRAND_COLOR = "orisoBrandColor";
  public static final String BRAND_LABEL_COLOR = "orisoBrandLabelColor";
  private static final String TENANT_ID_ATTRIBUTE = "tenantId";

  private final Function<String, Optional<String>> brandColor;

  public OrisoEmailTemplateProvider(KeycloakSession session) {
    this(session, tenantId -> TenantBrandColor.fromEnvironment().resolve(tenantId));
  }

  public OrisoEmailTemplateProvider(
      KeycloakSession session, Function<String, Optional<String>> brandColor) {
    super(session);
    this.brandColor = brandColor;
  }

  @Override
  protected EmailTemplate processTemplate(
      String subjectKey, List<Object> subjectAttributes, String template,
      Map<String, Object> attributes)
      throws EmailException {
    Map<String, Object> model = attributes == null ? new HashMap<>() : new HashMap<>(attributes);
    addBrandColors(model);
    return super.processTemplate(subjectKey, subjectAttributes, template, model);
  }

  /** Puts brand and label colour into {@code model}; leaves it unchanged on any failure. */
  void addBrandColors(Map<String, Object> model) {
    if (model.containsKey(BRAND_COLOR)) {
      return;
    }
    try {
      String tenantId = user == null ? null : user.getFirstAttribute(TENANT_ID_ATTRIBUTE);
      Optional<String> color = brandColor.apply(tenantId).map(EmailColors::usablePrimary);
      if (color.isPresent()) {
        String label = EmailColors.onPrimary(color.get());
        model.put(BRAND_COLOR, color.get());
        model.put(BRAND_LABEL_COLOR, label);
      }
    } catch (RuntimeException e) {
      // Branding is decoration: keep the theme defaults.
    }
  }
}
