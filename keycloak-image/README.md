# ORISO Keycloak image (stock + otp-config SPI)

Custom Keycloak image: stock `quay.io/keycloak/keycloak:26.8.2-3` (pinned by
digest) plus the
onlineBeratung **otp-config SPI**, which provides

- `GET/PUT/POST/DELETE /realms/<realm>/otp-config/**` — the REST endpoints the
  UserService calls for 2FA setup (`fetch-otp-setup-info`, `setup-otp`,
  `delete-otp`, `send-verification-mail`, `setup-otp-mail`),
- the direct-grant authenticators `app-authenticator` (TOTP app, returns the
  `otpType` challenge JSON the frontend expects) and `email-authenticator`
  (login-time email OTP),
- the `MAIL_OTP` credential provider and OTP mail sender (uses the realm's
  SMTP settings and the `otp-email.ftl` theme template already shipped in
  `charts/keycloak/keycloak-resources/custom-theme`).

## Provenance

Vendored from
[Onlineberatung/onlineberatung-keycloak-otp](https://github.com/Onlineberatung/onlineberatung-keycloak-otp)
at commit `fbafb2bab381ffc0c2b31c0d895713fd97e3ef2d` (AGPL, same upstream family
as the ORISO services). Local changes for Keycloak 26.6.3:

1. `pom.xml`: `keycloak.version` 22.0.3 → 26.6.3; added `resteasy-core` (test
   scope) because Keycloak ≥ 24 no longer exposes a JAX-RS `RuntimeDelegate`
   transitively.
2. `AppOtpCredentialService.deleteCredentials`: replaced the removed
   `CredentialHelper.deleteOTPCredential` with
   `SubjectCredentialManager.removeStoredCredentialById`.

All 53 upstream unit tests pass against 26.6.3.

The runtime and all three SPI modules were moved to Keycloak 26.8.2 so the
image passes the unchanged Trivy gate. The stock 26.8.2 image still bundles
Guava 33.6.0-jre (fixed in 33.7.2-jre, upstream keycloak/keycloak#54855), so
the Dockerfile replaces that jar in place with the checksum-pinned 33.7.2-jre
from Maven Central before `kc.sh build`. Drop that step once the pinned
upstream image ships the fixed Guava.

## Build

```sh
docker build -t ghcr.io/openresilienceinitiative/oriso-keycloak:26.8.2-otp keycloak-image/
```

CI builds and pushes on changes under `keycloak-image/**` (see
`.github/workflows/keycloak-image.yml`).

## Required environment

| Variable             | Example                   | Why                                                                                           |
| -------------------- | ------------------------- | --------------------------------------------------------------------------------------------- |
| `ORISO_APP_BASE_URL` | `https://app.oriso-test.internal` | App origin the `oriso` email theme builds every mail link from (privacy, imprint, settings…). |
| `EMAIL_BRANDING_NAME` | `Care Portal` | Required product name shared with UserService; no built-in name. |
| `EMAIL_LEGAL_ORGANISATION_NAME` | `Example Foundation e.V.` | Required separate legal organisation shown in the mail footer. |

`themes/oriso/email/theme.properties` reads it as `${env.ORISO_APP_BASE_URL}`;
Keycloak substitutes `${env.X}` in theme properties when it loads a theme
(`DefaultThemeManager.ExtendingTheme#substituteProperties`, Keycloak 26.6.3).
An unset variable would stay as literal text in every link, so the SPI's
`RealmOtpResourceProviderFactory#init` refuses to start the server when the
value is missing, blank, not an absolute `http(s)://host[:port]` origin (no path,
no trailing slash) or a placeholder: `your-domain`, or a host under
`example.com`, `example.org`, `example.net`, `example.test` or `.invalid` (same
set as UserService and Helm). Tests use `app.oriso-test.internal` as a valid
value: `.internal` is reserved for private use and is not a placeholder. The
SPI also refuses to start when either name is missing, blank or an unresolved
environment placeholder. The legal name never falls back to the product name.
The operator should keep it consistent with the platform tenant (ID 0) legal
identity used by UserService's tenant-aware mail footer; this environment
variable does not replace that resolver.
These checks live in the SPI, not in the Docker `ENTRYPOINT`, because Helm
overrides the container command.

## Mail logo

The header of the OTP and password-reset mails shows the platform name, and
beside it a logo, chosen in this order:

1. the recipient's Träger logo — Admin → Appearance → Logo, the detailed
   variant, not the favicon — when the user carries a positive `tenantId`
   attribute: `${ORISO_APP_BASE_URL}/service/tenant/public/branding/<tenantId>/logo`
   (TenantService, public, no cookie needed);
2. otherwise the platform logo from the optional `ORISO_LOGO_URL`
   (theme.properties: `orisoLogoUrl=${env.ORISO_LOGO_URL:}`), only when it is
   an address beneath the HTTPS `ORISO_APP_BASE_URL`;
3. otherwise no image, just the name.

Mail clients block `data:` images, so the logo is always an absolute URL on the
app's own origin; a foreign host would learn who opened the mail and when. The
name is already beside the logo, so the logo is decorative (`alt=""`): if it
does not load, nothing replaces it. A head rule hides Chromium's broken-image
icon; other clients may still draw an empty frame (Outlook desktop a box).

| Variable         | Example                                                          | Why                                                   |
| ---------------- | ---------------------------------------------------------------- | ----------------------------------------------------- |
| `ORISO_LOGO_URL` | `https://app.oriso-test.internal/service/tenant/public/branding/logo` | Optional. Platform logo for users without a Träger. Unset = name only. |

## Mail brand colour

Every mail of the `oriso` theme — the OTP mail and Keycloak's own flows such as
password reset — takes the brand colour for the bar above the headline and the
button fill (ORISO-UserService#1809). A template cannot call HTTP, so the SPI's
`OrisoEmailTemplateProvider` (a `FreeMarkerEmailTemplateProvider` subclass,
provider id `oriso`) adds to every template model:

- `orisoBrandColor`: `theming.primaryColor` of the recipient's Träger
  (TenantService `GET /tenant/public/id/<tenantId>`, positive `tenantId` only),
  else of `GET /tenant/public/platform`;
- `orisoBrandLabelColor`: the button label on it, white on a dark colour, a
  dark tone of the same hue on a light one (UserService `EmailColors.onPrimary`).

Without a usable colour both stay unset and the theme default applies: neutral
black `#000000` with a white label (ADR-026, TenantService#328 decision 1).

A colour counts only if UserService's `EmailColors.usablePrimary` rule accepts
it (hex, not near-grey; `Hct` is a verbatim copy). Lookups time out after 2 s,
are cached for a minute, and never stop a mail. TenantService is reached at
`TENANT_SERVICE_API_URL` (cluster-internal, set by Helm) when present, else
through `${ORISO_APP_BASE_URL}/service`.

The provider needs no configuration: its factory has `order() = 100`, and with
no configured default Keycloak picks the highest positive order (the startup
debug log says `Set default provider for emailTemplate to oriso`).
`--spi-email-template--provider=freemarker` switches back to the built-in one.

Local run:

```sh
docker run -e ORISO_APP_BASE_URL=http://localhost:9001 \
  -e EMAIL_BRANDING_NAME='Care Portal' \
  -e EMAIL_LEGAL_ORGANISATION_NAME='Example Foundation e.V.' -p 8080:8080 \
  ghcr.io/openresilienceinitiative/oriso-keycloak:26.8.2-otp start-dev
```

The theme is generated in ORISO-Frontend (`npm run emails:keycloak`) and
copied here with `scripts/sync-email-theme.sh`; ORISO-Frontend is the source of
truth, never edit the theme files by hand.

## Realm requirements

The SPI's REST endpoints require a bearer token of a user holding the realm
role `otp-config-admin` as a direct mapping: the backend Keycloak admin
identity `svc-keycloak-admin` (ORISO-Helm#367). The service identity
`technical` is not accepted. The direct-grant flow
`direct-grant-2fa` must be bound as the realm's Direct Grant Flow — both are
included in `charts/keycloak/keycloak-resources/realm.json` for fresh imports;
for existing realms run `scripts/keycloak-apply-2fa-flow.sh`.

The technical user is a pure service identity: realm roles
`default-roles-online-beratung` and `technical` only, no `tenant-admin` and no
`realm-management` roles. The services grant it narrow authorities of their
own (ORISO-Helm#367). The Helm hook `keycloak-reconcile-service-identities`
converges existing realms to these role sets on every install and upgrade.
