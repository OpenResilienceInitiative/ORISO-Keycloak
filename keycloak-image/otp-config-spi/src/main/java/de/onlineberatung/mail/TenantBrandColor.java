package de.onlineberatung.mail;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import de.onlineberatung.config.AppBaseUrl;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.LongSupplier;
import org.jboss.logging.Logger;

/**
 * The brand colour of the OTP mail (ORISO-UserService#1809): the recipient's Träger colour, else
 * the platform colour, else nothing, in which case the template keeps its theme default.
 *
 * <ol>
 *   <li>Träger: {@code theming.primaryColor} of TenantService {@code GET
 *       /tenant/public/id/{tenantId}}, for the user's positive numeric {@code tenantId} attribute
 *       (the same attribute the template already uses for the logo).
 *   <li>Platform: {@code theming.primaryColor} of {@code GET /tenant/public/platform}.
 * </ol>
 *
 * <p>Each colour must pass {@link EmailColors#usablePrimary(String)}, the UserService rule. A
 * lookup never throws: a slow, missing or broken TenantService only costs the brand colour, never
 * the code mail. Results (including misses) are cached for a minute so a resend burst does not
 * become a request burst.
 *
 * <p>TenantService is reached at {@code TENANT_SERVICE_API_URL} (cluster-internal, the variable
 * the other services use) when set, otherwise through the public app origin {@code
 * ORISO_APP_BASE_URL}/service, where the ingress exposes the same public endpoints.
 */
public final class TenantBrandColor {

  public static final String TENANT_SERVICE_URL_ENV = "TENANT_SERVICE_API_URL";

  private static final Logger logger = Logger.getLogger(TenantBrandColor.class);
  private static final Duration TIMEOUT = Duration.ofSeconds(2);
  private static final long CACHE_NANOS = Duration.ofMinutes(1).toNanos();
  private static final int CACHE_LIMIT = 256;
  private static final ObjectMapper JSON = new ObjectMapper();
  private static final HttpClient HTTP =
      HttpClient.newBuilder()
          .connectTimeout(TIMEOUT)
          .followRedirects(HttpClient.Redirect.NEVER)
          .build();

  private static volatile TenantBrandColor shared;

  private final String publicTenantBase;
  private final Function<URI, String> fetch;
  private final LongSupplier clock;
  private final Map<String, Cached> cache = new ConcurrentHashMap<>();

  private record Cached(Optional<String> color, long storedAt) {}

  /**
   * @param publicTenantBase base of TenantService's public tenant API, without trailing slash
   *     (e.g. {@code http://tenantservice.ns:8081/tenant/public})
   * @param fetch returns the body of a 200 response, or {@code null}; may throw
   */
  TenantBrandColor(String publicTenantBase, Function<URI, String> fetch, LongSupplier clock) {
    this.publicTenantBase = publicTenantBase;
    this.fetch = fetch;
    this.clock = clock;
  }

  /** The process-wide resolver, configured from the container environment. */
  public static TenantBrandColor fromEnvironment() {
    TenantBrandColor current = shared;
    if (current == null) {
      current = new TenantBrandColor(baseFrom(System::getenv), TenantBrandColor::httpGet,
          System::nanoTime);
      shared = current;
    }
    return current;
  }

  static String baseFrom(Function<String, String> env) {
    String internal = env.apply(TENANT_SERVICE_URL_ENV);
    if (internal != null && internal.trim().matches("https?://[^\\s/?#]+/?")) {
      return stripSlash(internal.trim()) + "/tenant/public";
    }
    try {
      return AppBaseUrl.requireFromEnvironment(env) + "/service/tenant/public";
    } catch (IllegalStateException e) {
      return null;
    }
  }

  /** The usable brand colour as {@code #rrggbb}, or empty for the theme default. Never throws. */
  public Optional<String> resolve(String tenantIdAttribute) {
    try {
      if (publicTenantBase == null) {
        return Optional.empty();
      }
      if (tenantIdAttribute != null && tenantIdAttribute.matches("[1-9][0-9]{0,18}")) {
        Optional<String> tenant = cached(publicTenantBase + "/id/" + tenantIdAttribute);
        if (tenant.isPresent()) {
          return tenant;
        }
      }
      return cached(publicTenantBase + "/platform");
    } catch (RuntimeException e) {
      logger.warnf("OTP mail brand colour lookup failed, using the theme default: %s", e.toString());
      return Optional.empty();
    }
  }

  private Optional<String> cached(String url) {
    long now = clock.getAsLong();
    Cached hit = cache.get(url);
    if (hit != null && now - hit.storedAt() < CACHE_NANOS) {
      return hit.color();
    }
    Optional<String> color = lookup(url);
    if (cache.size() >= CACHE_LIMIT) {
      cache.clear();
    }
    cache.put(url, new Cached(color, now));
    return color;
  }

  private Optional<String> lookup(String url) {
    try {
      String body = fetch.apply(URI.create(url));
      if (body == null) {
        return Optional.empty();
      }
      JsonNode color = JSON.readTree(body).path("theming").path("primaryColor");
      return Optional.ofNullable(color.isTextual() ? EmailColors.usablePrimary(color.asText()) : null);
    } catch (Exception e) {
      logger.debugf("Brand colour lookup at %s failed: %s", url, e.toString());
      return Optional.empty();
    }
  }

  private static String httpGet(URI uri) {
    try {
      HttpResponse<String> response =
          HTTP.send(
              HttpRequest.newBuilder(uri)
                  .timeout(TIMEOUT)
                  .header("Accept", "application/json")
                  .GET()
                  .build(),
              HttpResponse.BodyHandlers.ofString());
      return response.statusCode() == 200 ? response.body() : null;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return null;
    } catch (Exception e) {
      logger.debugf("Brand colour request to %s failed: %s", uri, e.toString());
      return null;
    }
  }

  private static String stripSlash(String value) {
    return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
  }
}
