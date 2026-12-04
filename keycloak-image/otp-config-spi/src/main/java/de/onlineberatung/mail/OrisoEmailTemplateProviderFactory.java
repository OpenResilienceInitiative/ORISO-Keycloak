package de.onlineberatung.mail;

import org.keycloak.Config;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.email.EmailTemplateProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

/**
 * Registers {@link OrisoEmailTemplateProvider} as the default e-mail template provider.
 *
 * <p>No configuration needed: with several providers for an SPI and no configured default,
 * Keycloak picks the one with the highest positive {@link #order()}
 * (DefaultKeycloakSessionFactory#resolveDefaultProvider); the built-in {@code freemarker} has 0.
 * An operator can still force the built-in one with {@code --spi-email-template--provider=freemarker}.
 */
public class OrisoEmailTemplateProviderFactory implements EmailTemplateProviderFactory {

  public static final String ID = "oriso";

  @Override
  public EmailTemplateProvider create(KeycloakSession session) {
    return new OrisoEmailTemplateProvider(session);
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}

  @Override
  public String getId() {
    return ID;
  }

  @Override
  public int order() {
    return 100;
  }
}
