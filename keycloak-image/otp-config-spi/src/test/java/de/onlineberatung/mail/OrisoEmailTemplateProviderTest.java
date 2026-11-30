package de.onlineberatung.mail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import org.junit.Test;
import org.keycloak.email.EmailTemplateSpi;
import org.keycloak.email.freemarker.FreeMarkerEmailTemplateProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;
import org.keycloak.provider.ProviderFactory;
import org.keycloak.services.DefaultKeycloakSessionFactory;

public class OrisoEmailTemplateProviderTest {

  private static Map<String, Object> modelFor(
      String tenantId, Function<String, Optional<String>> brandColor) {
    UserModel user = mock(UserModel.class);
    when(user.getFirstAttribute("tenantId")).thenReturn(tenantId);
    OrisoEmailTemplateProvider provider =
        new OrisoEmailTemplateProvider(mock(KeycloakSession.class), brandColor);
    provider.setUser(user);
    Map<String, Object> model = new HashMap<>();
    provider.addBrandColors(model);
    return model;
  }

  @Test
  public void givesThePasswordResetMailTheTraegerColourAndAWhiteLabelOnDarkRed() {
    Map<String, Object> model =
        modelFor("7", id -> "7".equals(id) ? Optional.of("#A5000A") : Optional.empty());

    assertThat(model)
        .containsEntry("orisoBrandColor", "#a5000a")
        .containsEntry("orisoBrandLabelColor", "#ffffff");
  }

  @Test
  public void givesALightBrandColourADarkLabelThatReachesAa() {
    Map<String, Object> model = modelFor("7", id -> Optional.of("#f9a825"));
    String label = (String) model.get("orisoBrandLabelColor");

    assertThat(model).containsEntry("orisoBrandColor", "#f9a825");
    assertThat(label).isNotEqualTo("#ffffff");
    assertThat(EmailColors.contrastRatio("#f9a825", label)).isGreaterThanOrEqualTo(4.5d);
  }

  @Test
  public void labelColourMatchesUserService() {
    // Values from ORISO-UserService EmailColorsTest.
    assertThat(EmailColors.onPrimary("#a5000a")).isEqualTo("#ffffff");
    assertThat(EmailColors.onPrimary("#1c4f8f")).isEqualTo("#ffffff");
    assertThat(EmailColors.onPrimary("#f8e71c")).isEqualTo("#1f1c00");
    for (String seed : new String[] {"#f8e71c", "#ffff00", "#00ff00", "#f9a825", "#2e7d32"}) {
      assertThat(EmailColors.contrastRatio(seed, EmailColors.onPrimary(seed)))
          .as(seed)
          .isGreaterThanOrEqualTo(4.5d);
    }
  }

  @Test
  public void leavesTheThemeDefaultsWhenNothingUsableIsFoundOrTheLookupBreaks() {
    assertThat(modelFor("7", id -> Optional.empty())).isEmpty();
    assertThat(modelFor("7", id -> Optional.of("#808080"))).isEmpty();
    assertThat(modelFor("7", id -> Optional.of("#fff\" onload=\"x"))).isEmpty();
    assertThat(modelFor("7", id -> { throw new IllegalStateException("tenantservice down"); }))
        .isEmpty();
    assertThat(modelFor(null, id -> null)).isEmpty();
  }

  @Test
  public void keepsAColourTheCallerAlreadySet() {
    OrisoEmailTemplateProvider provider =
        new OrisoEmailTemplateProvider(mock(KeycloakSession.class), id -> Optional.of("#2e7d32"));
    Map<String, Object> model = new HashMap<>(Map.of("orisoBrandColor", "#1565c0"));

    provider.addBrandColors(model);

    assertThat(model).containsOnlyKeys("orisoBrandColor").containsEntry("orisoBrandColor", "#1565c0");
  }

  @Test
  public void isRegisteredAndWinsOverTheBuiltInProviderWithoutConfiguration() throws Exception {
    Path services =
        Path.of(System.getProperty("basedir"))
            .resolve("src/main/resources/META-INF/services/org.keycloak.email.EmailTemplateProviderFactory");
    assertThat(Files.readString(services).trim())
        .isEqualTo(OrisoEmailTemplateProviderFactory.class.getName());

    Map<String, ProviderFactory> factories = new LinkedHashMap<>();
    factories.put("freemarker", new FreeMarkerEmailTemplateProviderFactory());
    factories.put("oriso", new OrisoEmailTemplateProviderFactory());

    // Keycloak's own selection rule: configured default, else the only one, else highest order.
    assertThat(DefaultKeycloakSessionFactory.resolveDefaultProvider(factories, new EmailTemplateSpi()))
        .isEqualTo("oriso");
  }
}
