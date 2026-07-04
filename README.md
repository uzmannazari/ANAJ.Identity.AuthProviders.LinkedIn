# ANAJ.Identity.AuthProviders.LinkedIn

DNN Authentication Provider for LinkedIn OpenID Connect, implemented with the same provider-style structure used by the custom MyGov authentication provider.

## LinkedIn defaults

- Authorization: `https://www.linkedin.com/oauth/v2/authorization`
- Token: `https://www.linkedin.com/oauth/v2/accessToken`
- UserInfo: `https://api.linkedin.com/v2/userinfo`
- Scope: `openid profile email`

## Notes

1. In the LinkedIn Developer Portal, add the product **Sign In with LinkedIn using OpenID Connect**.
2. Add the exact DNN login callback URL in LinkedIn app redirect URLs.
3. In DNN Persona Bar > Settings > Security > Member Accounts > Authentication Systems, enable LinkedIn and enter Client ID / Client Secret.
4. In provider settings, keep `RequireVerifiedEmailForAutoLink` enabled unless you intentionally want email-only merging.

## Account linking behavior

- First match: DNN username generated from configured mode (`Email` or `LinkedInId`).
- Optional fallback: if `AutoLinkByEmail` is enabled and the LinkedIn email is verified, the provider reuses the existing DNN account with the same email.
- If no match exists and `AutoCreateUser` is enabled, a new approved DNN user is created.
