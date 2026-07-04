using System;
using System.Collections.Generic;
using System.Web;
using DotNetNuke.Entities.Portals;
using DotNetNuke.Services.Authentication.OAuth;

namespace ANAJ.Identity.AuthProviders.LinkedIn.Components
{
    /// <summary>
    /// Represents all LinkedIn provider settings used at runtime.
    /// DNN stores client id/secret in OAuthConfigBase and provider-specific behavior in portal settings, so this class merges both sources into one strongly typed model.
    /// </summary>
    public class LinkedInSettings
    {
        private const string Service = "LinkedIn";
        private const string Prefix = "Authentication.LinkedIn.";

        public bool Enabled { get; set; }
        public string ClientId { get; set; }
        public string ClientSecret { get; set; }
        public string AuthorizationEndpoint { get; set; }
        public string TokenEndpoint { get; set; }
        public string UserInfoEndpoint { get; set; }
        public string Scope { get; set; }
        public string CallbackUrl { get; set; }
        public string UsernameMode { get; set; }
        public bool AutoCreateUser { get; set; }
        public bool AutoLinkByEmail { get; set; }
        public bool RequireVerifiedEmailForAutoLink { get; set; }
        public bool SyncProfileOnLogin { get; set; }
        public string DefaultRoleName { get; set; }
        public string ProfileMappingJson { get; set; }
        public bool EnableDebugLog { get; set; }

        /// <summary>
        /// Returns safe provider defaults that match LinkedIn OpenID Connect and DNN profile sync expectations.
        /// Defaults keep debug logging disabled and map DNN Photo to the downloaded local image FileId instead of the remote LinkedIn URL.
        /// </summary>
        public static LinkedInSettings Defaults()
        {
            return new LinkedInSettings
            {
                Enabled = false,
                ClientId = string.Empty,
                ClientSecret = string.Empty,
                AuthorizationEndpoint = "https://www.linkedin.com/oauth/v2/authorization",
                TokenEndpoint = "https://www.linkedin.com/oauth/v2/accessToken",
                UserInfoEndpoint = "https://api.linkedin.com/v2/userinfo",
                Scope = "openid profile email",
                CallbackUrl = string.Empty,
                UsernameMode = "Email",
                AutoCreateUser = true,
                AutoLinkByEmail = true,
                RequireVerifiedEmailForAutoLink = true,
                SyncProfileOnLogin = true,
                DefaultRoleName = "Registered Users",
                ProfileMappingJson = "{\"LinkedInId\":\"sub\",\"Photo\":\"downloaded_picture\",\"LinkedInPictureUrl\":\"picture_url\",\"AuthProvider\":\"authProvider\",\"ExternalVerified\":\"externalVerified\"}",
                EnableDebugLog = false
            };
        }

        /// <summary>
        /// Loads the effective settings for one DNN portal.
        /// DNN OAuthConfigBase supplies the enabled state and credentials, while portal settings supply endpoints, mapping, and sync behavior.
        /// </summary>
        public static LinkedInSettings Load(int portalId)
        {
            var d = Defaults();
            var oauth = OAuthConfigBase.GetConfig(Service, portalId);
            d.Enabled = oauth.Enabled;
            d.ClientId = oauth.APIKey;
            d.ClientSecret = oauth.APISecret;

            var settings = PortalController.Instance.GetPortalSettings(portalId);
            d.AuthorizationEndpoint = GetString(settings, "AuthorizationEndpoint", d.AuthorizationEndpoint);
            d.TokenEndpoint = GetString(settings, "TokenEndpoint", d.TokenEndpoint);
            d.UserInfoEndpoint = GetString(settings, "UserInfoEndpoint", d.UserInfoEndpoint);
            d.Scope = GetString(settings, "Scope", d.Scope);
            d.CallbackUrl = GetString(settings, "CallbackUrl", d.CallbackUrl);
            d.UsernameMode = GetString(settings, "UsernameMode", d.UsernameMode);
            d.AutoCreateUser = GetBool(settings, "AutoCreateUser", d.AutoCreateUser);
            d.AutoLinkByEmail = GetBool(settings, "AutoLinkByEmail", d.AutoLinkByEmail);
            d.RequireVerifiedEmailForAutoLink = GetBool(settings, "RequireVerifiedEmailForAutoLink", d.RequireVerifiedEmailForAutoLink);
            d.SyncProfileOnLogin = GetBool(settings, "SyncProfileOnLogin", d.SyncProfileOnLogin);
            d.DefaultRoleName = GetString(settings, "DefaultRoleName", d.DefaultRoleName);
            d.ProfileMappingJson = GetString(settings, "ProfileMappingJson", d.ProfileMappingJson);
            d.EnableDebugLog = GetBool(settings, "EnableDebugLog", d.EnableDebugLog);
            return d;
        }

        /// <summary>
        /// Saves LinkedIn-specific options that are not part of DNN's shared OAuth credential model.
        /// Keeping these values namespaced per portal prevents conflicts with other authentication providers.
        /// </summary>
        public void SaveAdditional(int portalId)
        {
            Save(portalId, "AuthorizationEndpoint", AuthorizationEndpoint);
            Save(portalId, "TokenEndpoint", TokenEndpoint);
            Save(portalId, "UserInfoEndpoint", UserInfoEndpoint);
            Save(portalId, "Scope", Scope);
            Save(portalId, "CallbackUrl", CallbackUrl);
            Save(portalId, "UsernameMode", UsernameMode);
            Save(portalId, "AutoCreateUser", AutoCreateUser.ToString());
            Save(portalId, "AutoLinkByEmail", AutoLinkByEmail.ToString());
            Save(portalId, "RequireVerifiedEmailForAutoLink", RequireVerifiedEmailForAutoLink.ToString());
            Save(portalId, "SyncProfileOnLogin", SyncProfileOnLogin.ToString());
            Save(portalId, "DefaultRoleName", DefaultRoleName);
            Save(portalId, "ProfileMappingJson", ProfileMappingJson);
            Save(portalId, "EnableDebugLog", EnableDebugLog.ToString());
        }

        /// <summary>
        /// Resolves the callback URL used for both authorization and token exchange.
        /// A configured callback wins; otherwise the current DNN login page URL is cleaned and reused to preserve portal-specific routing.
        /// </summary>
        public string GetCallbackUrl(Uri currentRequestUrl)
        {
            if (!string.IsNullOrWhiteSpace(CallbackUrl)) return NormalizeCallbackUrl(CallbackUrl.Trim());

            // The callback must be the DNN login/authentication page where this
            // provider control is actually loaded. Do not collapse it to the
            // portal root. Keep stable DNN query parameters such as tabid/ctl,
            // but remove OAuth response parameters before sending the value to
            // LinkedIn and before exchanging the authorization code for tokens.
            return NormalizeCallbackUrl(RemoveOAuthResponseParameters(currentRequestUrl));
        }

        /// <summary>
        /// Removes transient OAuth response parameters from a callback URL.
        /// This prevents stale code/state/error values from being sent back to LinkedIn during a new authorization attempt.
        /// </summary>
        private static string RemoveOAuthResponseParameters(Uri url)
        {
            if (url == null) return string.Empty;

            var query = HttpUtility.ParseQueryString(url.Query ?? string.Empty);
            query.Remove("code");
            query.Remove("state");
            query.Remove("error");
            query.Remove("error_description");
            query.Remove("error_uri");

            var builder = new UriBuilder(url)
            {
                Query = query.Count == 0 ? string.Empty : query.ToString(),
                Fragment = string.Empty
            };

            return builder.Uri.ToString();
        }

        /// <summary>
        /// Normalizes callback URLs by removing fragments and default ports.
        /// LinkedIn compares redirect_uri values strictly, so this keeps generated values stable.
        /// </summary>
        private static string NormalizeCallbackUrl(string url)
        {
            if (string.IsNullOrWhiteSpace(url)) return string.Empty;
            Uri uri;
            if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out uri)) return url.Trim();

            var builder = new UriBuilder(uri) { Fragment = string.Empty };
            if ((builder.Scheme == "https" && builder.Port == 443) ||
                (builder.Scheme == "http" && builder.Port == 80))
            {
                builder.Port = -1;
            }

            return builder.Uri.ToString();
        }

        /// <summary>
        /// Reads a namespaced string portal setting and falls back to the supplied default when the setting is missing or empty.
        /// </summary>
        private static string GetString(IDictionary<string, string> settings, string key, string defaultValue)
        {
            string value;
            return settings != null && settings.TryGetValue(Prefix + key, out value) && !string.IsNullOrWhiteSpace(value) ? value : defaultValue;
        }

        /// <summary>
        /// Reads a namespaced Boolean portal setting using DNN's string-based portal settings storage.
        /// Invalid values intentionally fall back to defaults to keep login operational.
        /// </summary>
        private static bool GetBool(IDictionary<string, string> settings, string key, bool defaultValue)
        {
            bool parsed;
            var value = GetString(settings, key, defaultValue.ToString());
            return bool.TryParse(value, out parsed) ? parsed : defaultValue;
        }

        /// <summary>
        /// Saves a single provider setting with the LinkedIn namespace prefix.
        /// </summary>
        private static void Save(int portalId, string key, string value)
        {
            PortalController.UpdatePortalSetting(portalId, Prefix + key, value ?? string.Empty);
        }
    }
}
