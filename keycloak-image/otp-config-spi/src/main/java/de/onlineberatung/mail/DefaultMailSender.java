package de.onlineberatung.mail;

import de.onlineberatung.credential.CredentialContext;
import de.onlineberatung.otp.Otp;
import de.onlineberatung.otp.OtpMailSender;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.email.freemarker.FreeMarkerEmailTemplateProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.UserModelDelegate;

import java.util.HashMap;
import java.util.Optional;
import java.util.function.Function;

import static java.util.Collections.emptyList;

public class DefaultMailSender implements OtpMailSender {

  private static final int MINUTE_IN_SECONDS = 60;
  private static final String OTP_MAIL_TEMPLATE = "otp-email.ftl";
  private static final String EMAIL_SUBJECT = "emailSubject";
  private static final String OTP_ATTRIBUTE = "otp";
  private static final String TTL_ATTRIBUTE = "ttl";
  /** The Träger's (or platform's) colour; absent means the theme default. */
  static final String BRAND_COLOR_ATTRIBUTE = "orisoBrandColor";
  private static final String TENANT_ID_ATTRIBUTE = "tenantId";

  private final Function<String, Optional<String>> brandColor;

  public DefaultMailSender() {
    this(tenantId -> TenantBrandColor.fromEnvironment().resolve(tenantId));
  }

  DefaultMailSender(Function<String, Optional<String>> brandColor) {
    this.brandColor = brandColor;
  }

  @Override
  public void sendOtpCode(Otp otp, CredentialContext context) throws MailSendingException {
    try {
      var mailRecipient = createMailRecipient(otp, context);
      var mailAttributes = createMailAttributes(otp);
      putBrandColor(mailAttributes, context.getUser());
      var mailTemplateProvider = createMailTemplateProvider(context, mailRecipient);

      mailTemplateProvider.send(EMAIL_SUBJECT, emptyList(), OTP_MAIL_TEMPLATE, mailAttributes);
    } catch (Exception e) {
      throw new MailSendingException("failed to send otp mail", e);
    }
  }

  // Wrap the user so the verification email goes to the address being
  // enrolled without persisting it as the account email before verification.
  private UserModel createMailRecipient(Otp otp, CredentialContext context) {
    return new UserModelDelegate(context.getUser()) {
      @Override
      public String getEmail() {
        return otp.getEmail();
      }
    };
  }

  private HashMap<String, Object> createMailAttributes(Otp otp) {
    var attributes = new HashMap<String, Object>();
    attributes.put(OTP_ATTRIBUTE, otp.getCode());
    var ttlInSeconds = otp.getTtlInSeconds() > 0 ? otp.getTtlInSeconds() : 60;
    attributes.put(TTL_ATTRIBUTE, Math.floorDiv(ttlInSeconds, MINUTE_IN_SECONDS));
    return attributes;
  }

  // Branding is decoration: whatever goes wrong here, the code mail still goes out.
  void putBrandColor(HashMap<String, Object> attributes, UserModel user) {
    try {
      String tenantId = user == null ? null : user.getFirstAttribute(TENANT_ID_ATTRIBUTE);
      brandColor.apply(tenantId)
          .map(EmailColors::usablePrimary)
          .ifPresent(color -> attributes.put(BRAND_COLOR_ATTRIBUTE, color));
    } catch (RuntimeException e) {
      // Keep the theme default.
    }
  }

  private EmailTemplateProvider createMailTemplateProvider(CredentialContext context,
      UserModel mailRecipient) {
    var emailTemplateProvider = new FreeMarkerEmailTemplateProvider(context.getSession());
    emailTemplateProvider.setRealm(context.getRealm());
    emailTemplateProvider.setUser(mailRecipient);
    return emailTemplateProvider;
  }
}

