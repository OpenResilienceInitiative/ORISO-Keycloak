package de.onlineberatung.mail;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.Test;
import org.keycloak.models.UserModel;

public class TenantBrandColorTest {

  private static final String BASE = "http://tenantservice.test:8081/tenant/public";

  private final Map<String, String> bodies = new HashMap<>();
  private final List<String> requested = new ArrayList<>();
  private final AtomicLong now = new AtomicLong();

  private TenantBrandColor resolver() {
    return new TenantBrandColor(BASE, this::fetch, now::get);
  }

  private String fetch(URI uri) {
    requested.add(uri.toString());
    String body = bodies.get(uri.toString());
    if ("THROW".equals(body)) {
      throw new IllegalStateException("connection refused");
    }
    return body;
  }

  private static String theming(String primary) {
    return "{\"id\":7,\"theming\":{\"primaryColor\":\"" + primary + "\",\"secondaryColor\":\"#000000\"}}";
  }

  @Test
  public void usesTheColourOfTheRecipientsTraeger() {
    bodies.put(BASE + "/id/7", theming("#2E7D32"));

    assertThat(resolver().resolve("7")).contains("#2e7d32");
  }

  @Test
  public void fallsBackToThePlatformColourWhenTheTraegerHasNoUsableColour() {
    bodies.put(BASE + "/platform", theming("#1565c0"));
    for (String tenantBody : List.of(theming("#808080"), theming("red"), "{}", "not json", "THROW")) {
      bodies.put(BASE + "/id/7", tenantBody);

      assertThat(new TenantBrandColor(BASE, this::fetch, now::get).resolve("7"))
          .as(tenantBody)
          .contains("#1565c0");
    }
  }

  @Test
  public void yieldsNothingWhenNeitherTraegerNorPlatformHasAColour() {
    bodies.put(BASE + "/id/7", "THROW");
    bodies.put(BASE + "/platform", "THROW");

    assertThat(resolver().resolve("7")).isEmpty();
    assertThat(new TenantBrandColor(null, this::fetch, now::get).resolve("7")).isEmpty();
  }

  @Test
  public void neverPutsAnInvalidTenantIdIntoTheUrl() {
    bodies.put(BASE + "/platform", theming("#1565c0"));
    for (String tenantId : java.util.Arrays.asList(null, "", "0", "-3", "7/../../x", "7?x=1")) {
      requested.clear();

      assertThat(new TenantBrandColor(BASE, this::fetch, now::get).resolve(tenantId))
          .contains("#1565c0");
      assertThat(requested).as(String.valueOf(tenantId)).containsExactly(BASE + "/platform");
    }
  }

  @Test
  public void cachesLookupsForAMinute() {
    bodies.put(BASE + "/id/7", theming("#2e7d32"));
    TenantBrandColor resolver = resolver();

    resolver.resolve("7");
    resolver.resolve("7");
    assertThat(requested).hasSize(1);

    now.addAndGet(61_000_000_000L);
    resolver.resolve("7");
    assertThat(requested).hasSize(2);
  }

  @Test
  public void prefersTheClusterInternalTenantServiceAndElseThePublicOrigin() {
    assertThat(TenantBrandColor.baseFrom(Map.of(
            "TENANT_SERVICE_API_URL", "http://tenantservice.oriso:8081",
            "ORISO_APP_BASE_URL", "https://app.oriso-test.internal")::get))
        .isEqualTo("http://tenantservice.oriso:8081/tenant/public");
    assertThat(TenantBrandColor.baseFrom(
            Map.of("ORISO_APP_BASE_URL", "https://app.oriso-test.internal")::get))
        .isEqualTo("https://app.oriso-test.internal/service/tenant/public");
    assertThat(TenantBrandColor.baseFrom(Map.<String, String>of()::get)).isNull();
  }

  @Test
  public void rejectsNearGreyAndInvalidColoursLikeUserService() {
    assertThat(EmailColors.usablePrimary("#F8E71C")).isEqualTo("#f8e71c");
    assertThat(EmailColors.usablePrimary("#fc0")).isEqualTo("#ffcc00");
    assertThat(EmailColors.usablePrimary("#a5000a")).isEqualTo("#a5000a");
    assertThat(EmailColors.usablePrimary("#808080")).isNull();
    assertThat(EmailColors.usablePrimary("#000000")).isNull();
    assertThat(EmailColors.usablePrimary(null)).isNull();
    assertThat(EmailColors.usablePrimary("red")).isNull();
    assertThat(EmailColors.usablePrimary("#fff;background:url(x)")).isNull();
  }

  @Test
  public void mailSenderPassesTheTraegerColourToTheTemplate() {
    UserModel user = mock(UserModel.class);
    when(user.getFirstAttribute("tenantId")).thenReturn("7");
    HashMap<String, Object> attributes = new HashMap<>();

    new DefaultMailSender(id -> "7".equals(id) ? Optional.of("#2e7d32") : Optional.empty())
        .putBrandColor(attributes, user);

    assertThat(attributes).containsEntry(DefaultMailSender.BRAND_COLOR_ATTRIBUTE, "#2e7d32");
  }

  @Test
  public void mailSenderKeepsTheThemeDefaultWhenTheLookupBreaks() {
    UserModel user = mock(UserModel.class);
    when(user.getFirstAttribute("tenantId")).thenReturn("7");
    HashMap<String, Object> attributes = new HashMap<>();

    new DefaultMailSender(id -> { throw new IllegalStateException("boom"); })
        .putBrandColor(attributes, user);
    new DefaultMailSender(id -> Optional.of("#fff\" onload=\"x")).putBrandColor(attributes, user);
    new DefaultMailSender(id -> Optional.empty()).putBrandColor(attributes, null);

    assertThat(attributes).doesNotContainKey(DefaultMailSender.BRAND_COLOR_ATTRIBUTE);
  }
}
