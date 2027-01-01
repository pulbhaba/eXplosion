# 18. Consumer Guide

This page is for a project that runs eXplosion as its authentication server: you do not fork it, you pin a release and
add your own configuration (and, if needed, your own database migrations) next to it. The
[Albedo profile](15_Configuration_and_Deployment_Reference_v1.md#albedo-profile) is the worked example.

## Pinning a release

Pick one of these and always name an exact release tag, never a branch:

- **Git submodule** at a release tag, built with the project's Gradle wrapper:
  `git submodule add https://github.com/pulbhaba/eXplosion explosion && git -C explosion checkout v0.6.0`.
  Commit the submodule pointer; upgrading is moving the pointer to a newer tag.
- **Release JAR**: download `explosion-<tag>.jar` and `explosion-<tag>.jar.sha256` from
  [GitHub Releases](https://github.com/pulbhaba/eXplosion/releases), verify the checksum and run
  `java -jar explosion-<tag>.jar`.
- **Docker image**: build the image from the released JAR (see
  [CI and releases](15_Configuration_and_Deployment_Reference_v1.md#ci-and-releases)) and tag it with the release.

All of them run the same application; your project is only configuration, environment variables and optional
migrations.

## A profile overlay

Put everything specific to your project in a Spring profile file, `application-<project>.properties`, and activate it
next to the environment profile: `SPRING_PROFILES_ACTIVE=prod,<project>`. Without your profile the service registers
no client and uses neutral branding, so the core carries none of your settings.

The Albedo overlay ([albedo-auth](https://github.com/pulbhaba/albedo-auth), `config/application-albedo.properties`, kept outside the eXplosion jar) shows the pieces:

- the clients, `app.auth.clients[<i>].*`;
- the roles, `app.auth.roles[<i>].*`;
- branding: `spring.banner.location`, `app.auth.mfa.issuer` and `notification.email.subject`;
- CORS origins, `app.auth.cors.allowed-origins`, read from `APP_AUTH_CORS_ALLOWED_ORIGINS`.

A consumer that uses a release JAR or image supplies its profile file next to the JAR (`./config/` or
`SPRING_CONFIG_ADDITIONAL_LOCATION`) or sets the same keys as environment variables.

## Configuration

Every property can be an environment variable (`app.auth.clients[0].client-id` is `APP_AUTH_CLIENTS_0_CLIENT_ID`).
The [configuration reference](15_Configuration_and_Deployment_Reference_v1.md#configuration) lists them all; these are
the ones a consumer sets.

**Clients.** One entry per application that signs users in or calls an API, under `app.auth.clients[<i>].*`:

| Key | Notes |
| --- | --- |
| `client-id`, `type`, `secret` | `confidential` (default, with a secret) or `public` (no secret, PKCE). |
| `grant-types` | `authorization_code`, `refresh_token`, `client_credentials`. `password` is a compatibility option, below. |
| `redirect-uris`, `post-logout-redirect-uris` | Where the code and the end-session endpoint may redirect. |
| `audiences` | The `aud` of the client's access tokens; empty means the client id. The resource servers you run must accept them. |
| `subject-type` | `opaque` (default) puts an immutable opaque id in `sub`; `username` keeps the username, for consumers whose data is keyed on it. The `preferred_username` claim carries the username either way. |

Never switch a client's `subject-type` once users hold data under the old subject; see
[Subject](05_JWT_Token_Generation_v1.md#subject).

**The password grant** (the resource-owner password credentials grant) is compatibility-only. It is available to a
client only when `password` is in that client's `grant-types`; a client without it gets `unauthorized_client`. New
consumers should use the authorization code flow with PKCE. The `albedo` profile keeps `password` for its web client.

**Roles.** `app.auth.roles[<i>].name`, `.description`, `.requestable` and `.assignable`. Without a profile only
`ROLE_ADMIN` and `ROLE_USER` exist; add your own (for example `ROLE_EDITOR`). See
[Roles](15_Configuration_and_Deployment_Reference_v1.md#roles).

**Branding.** `spring.banner.location`, `app.auth.mfa.issuer` (the name an authenticator app shows) and
`notification.email.subject`.

**CORS.** `app.auth.cors.allowed-origins` lists the browser origins that may call the service. It is empty by
default and a wildcard is refused under `prod`.

**Password reset.** To offer the hosted reset pages, choose a notification provider, set
`app.auth.password-reset.link-base-url` to this service's address with `/password-reset`, and turn on
`app.auth.password-reset.sign-in-link`. See [Hosted pages](06_Password_Reset_v1.md#hosted-pages).

**Direct visits.** Set `app.auth.application-sign-in-url` to your application's address that starts a sign-in, so that
someone who opens this service's `/` or `/login` ends in your application instead of on a `404`. See
[the setting](15_Configuration_and_Deployment_Reference_v1.md#other-settings).

**Email verification and social account linking.** Set `app.auth.email-verification.link-base-url` to a page of
your application that reads the token from its URL and posts it to `POST /public/email-verification`; tune
`token-ttl` (default `PT24H`) and `resend-interval` (default `PT1M`), and brand the message with
`notification.email.verification.subject` and `.body-template`. Choose `app.auth.social.linking-policy`: `never`,
`verified-email` (default) or `verified-provider-email`; only Google's `email_verified` is trusted unless you set
`app.auth.social-login.providers.<id>.trust-email-verified`. See
[Email verification](07_Security_Considerations_v1.md#email-verification),
[Account linking policy](11_Social_Login_v1.md#account-linking-policy) and the
[settings](15_Configuration_and_Deployment_Reference_v1.md#other-settings).

**Secrets and the production check.** Under the `prod` profile the service refuses to start while a development
fallback is in place: signing key, MFA key, encryption secret and salt, database password, CORS and weak client
secrets. Pass your secrets from the environment or a secrets manager; the full rules are in
[Production-required settings](15_Configuration_and_Deployment_Reference_v1.md#production-required-settings).

## Consumer migrations

If your project needs tables of its own in the auth database, give Flyway your scripts with
`app.auth.extra-migration-locations` (environment variable `APP_AUTH_EXTRA_MIGRATION_LOCATIONS`), a comma-separated
list of Flyway locations appended to the core `classpath:db/migration`. It is empty by default.

```properties
app.auth.extra-migration-locations=filesystem:/opt/explosion/migrations
# or a folder packaged on the classpath, for a consumer that builds its own JAR
app.auth.extra-migration-locations=classpath:db/consumer
```

**Versioning rule.** The core owns `V1` to `V999`; a consumer's migrations are `V1000` and higher
(`V1000__add_project_table.sql`). Core migrations therefore never collide with yours, and yours run after the
core ones in the same Flyway run, in version order. Startup fails, naming the script, when a consumer location holds
a migration below `V1000`. A test in the core build fails if a core migration ever reaches `V1000`.

Consumer migrations follow the same rules as [core migrations](13_Database_Migrations_v1.md#adding-a-migration): never
edit one that has been applied, keep each script small, and back up first. Do not alter core tables; add your own
tables and reference `users.id` if you need to.

## Upgrading between releases

1. Read the release notes of every release between your tag and the target, and
   [Database migrations](13_Database_Migrations_v1.md) for new schema versions.
2. Take a database backup ([Operations](14_Operations_v1.md)); MySQL commits DDL implicitly, so a failed migration
   cannot be rolled back.
3. Move the submodule pointer, JAR or image to the new tag and start it. Pending core and consumer migrations run on
   startup, before the service accepts requests.
4. Check `/actuator/health/readiness` and sign in once.

Rolling back a release that ran migrations means restoring the backup.
