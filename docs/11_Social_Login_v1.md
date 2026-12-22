# 11. Social Login (Federated Identity)

eXplosion supports Social Login (Federated Identity) using OAuth 2.0 and OpenID Connect (OIDC). This allows users to sign in using their existing accounts from providers like Google, Facebook, and GitHub.

## Overview

Social login is implemented using Spring Security OAuth2 Client. When enabled, users can authenticate via a third-party provider, and eXplosion will automatically create or link a local user account based on the information provided by the social provider.

## Configuration

Social login is opt-in and can be configured in `auth-api/src/main/resources/application-social.properties`.

### Enabling Providers

You can enable or disable specific providers using properties:

```properties
app.auth.social-login.enabled=true
app.auth.social-login.providers.google.enabled=true
app.auth.social-login.providers.facebook.enabled=true
app.auth.social-login.providers.github.enabled=true
```

### Provider Credentials

For each enabled provider, you must provide a `client-id` and `client-secret` obtained from the provider's developer console.

```properties
spring.security.oauth2.client.registration.google.client-id=${GOOGLE_CLIENT_ID}
spring.security.oauth2.client.registration.google.client-secret=${GOOGLE_CLIENT_SECRET}
spring.security.oauth2.client.registration.google.scope=openid,profile,email
```

## Supported Providers

- **Google**: Supports OIDC.
- **Facebook**: Supports OAuth 2.0.
- **GitHub**: Supports OAuth 2.0.
- **Microsoft**: Configuration placeholder exists, disabled by default.

## Flow

1. **Initiate Login**: The client application redirects the user to the eXplosion social login initiation endpoint (e.g., `/oauth2/authorization/google`).
2. **Provider Authentication**: The user is redirected to the social provider (e.g., Google) to authenticate and authorize the application.
3. **Callback**: The provider redirects back to eXplosion with an authorization code.
4. **Token Exchange**: eXplosion exchanges the code for an access token and retrieves the user's profile.
5. **User Mapping**: eXplosion maps the provider identity to a local `User` entity (see
   [Account linking policy](#account-linking-policy)). An identity linked earlier signs in to its account. An
   identity that matches no account gets a new account, with the provider email address (or, without one, the
   provider's preferred username or subject) as its username. These usernames are exempt from the local
   [username policy](03_User_Registration_v1.md#username-policy). An identity that matches an existing account is
   linked to it only if the linking policy allows it; otherwise the sign-in fails (`/login?error`).
6. **Session/Token Issuance**: A local session is established, or an OAuth2 token is issued to the client.

## Account linking policy

A provider identity is the provider's registration id (for example `google`) and its stable subject for the user
(`sub` for OpenID Connect providers, `id` for GitHub and Facebook). Linked identities are stored in
`user_federated_identities`; a linked identity always signs in to its account, whatever its email address says
later.

An identity that is not linked yet matches an existing account when the account's email address equals the
provider's address, or the account's username equals the username a new account would get, ignoring case. For
such a match `app.auth.social.linking-policy` (env: `APP_AUTH_SOCIAL_LINKING_POLICY`) decides:

| Policy | Links an unlinked identity to the matching account when |
| --- | --- |
| `never` | Never. The sign-in is refused and grants no access to the account. New accounts are still created and linked for identities that match no account. |
| `verified-email` (default) | The provider asserts the address is verified, it is the account's address, and the account verified it here ([Email verification](07_Security_Considerations_v1.md#email-verification)). |
| `verified-provider-email` | The provider asserts the address is verified and it is the account's address, verified here or not. |

Every policy refuses an identity whose address the provider does not assert as verified, an identity without an
address, a match on the username alone (the account's address differs) and a match of more than one account. So an
attacker who adds someone else's address to a provider account, without proving it, never reaches that person's
account here. `verified-email` is the default because both sides must have proved control of the same mailbox,
which is no weaker than the password reset by email. `verified-provider-email` also links to an account whose
address was never verified here: someone who registered that address without owning it would then share the
account with its real owner.

**Behaviour before #93.** The service linked an identity to the account whose username equalled the provider's
address (or, without an address, its preferred username or subject), with no verification and no stored link.
`verified-provider-email` is the closest policy; none of the three reproduces that behaviour, which allowed an
account takeover with an unverified provider address. The `albedo` profile does not enable social login, so Albedo
is not affected and no Albedo setting changes.

**Verified provider addresses.** Only an `email_verified` claim of `true` counts, and only from providers trusted
for it:

- Google: trusted by default (its `email_verified` claim).
- GitHub: not trusted. Its user-info `email` carries no verification flag, and this service does not read GitHub's
  emails API (`/user/emails`).
- Facebook: not trusted; Facebook does not document that the addresses it returns are verified.
- Microsoft and custom providers: not trusted by default.

Set `app.auth.social-login.providers.<id>.trust-email-verified=true` only for a provider that verifies addresses
before it reports `email_verified: true` (for example your own Keycloak), or `false` to stop trusting Google.

**New accounts.** A new account created by a social sign-up starts with `email_verified` true when the provider
asserts the address is verified, and false otherwise. Linking an existing account never changes its flag.

**Upgrading.** Accounts created by social sign-up before #93 have no stored link. On their next social sign-in
they are matched by address and linked under the policy. With `verified-provider-email` a Google identity links
at once. With `verified-email` (the default) the account must verify its address first: its owner sets a password
through the password reset, signs in with it and requests a verification link. With `never` the identity is not
linked. Identities of providers that are not trusted for `email_verified` (GitHub, Facebook) are refused under
every policy; those users keep access through the password reset and password sign-in.

## OpenID Connect providers

Google and Microsoft sign in with OpenID Connect (`openid` scope). Their logins go through the same account
mapping (`FederatedIdentityOAuth2UserService.loadOidcUser`, registered as the OIDC user service), so they reach
local accounts like the OAuth 2.0 providers.

## Implementation Details

The core logic for handling social logins is located in:
- `FederatedIdentityOAuth2UserService`: Custom service that handles the mapping between OAuth2/OIDC user attributes and the local `User` entity, and applies the linking policy.
- `SocialLinkingProperties`: The linking policy (`app.auth.social.linking-policy`).
- `SocialLoginProperties`: Configuration properties for social login.
- `application-social.properties`: Externalized configuration for providers.

## Development Notes

- For local development, ensure that the redirect URIs configured in the provider's console match your local environment (e.g., `http://localhost:8080/login/oauth2/code/google`).
- Social login is disabled by default in the main `application.properties`. To enable it, set `app.auth.social-login.enabled=true` and ensure the `social` Spring profile is active or properties are correctly set.
