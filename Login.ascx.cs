using System;
using System.Collections.Specialized;
using System.Web;
using DotNetNuke.Common;
using ANAJ.Identity.AuthProviders.LinkedIn.Components;
using DotNetNuke.Entities.Users;
using DotNetNuke.Services.Authentication;
using DotNetNuke.Services.Authentication.OAuth;
using DotNetNuke.Services.Exceptions;
using DotNetNuke.Services.Localization;

namespace ANAJ.Identity.AuthProviders.LinkedIn
{
    /// <summary>
    /// DNN authentication login control for LinkedIn OpenID Connect.
    /// It owns the WebForms page lifecycle, while OAuth protocol details and user synchronization are delegated to component services.
    /// </summary>
    public partial class Login : OAuthLoginBase
    {
        private LinkedInUserInfo _currentProfile;

        public override bool SupportsRegistration { get { return true; } }
        protected override string AuthSystemApplicationName { get { return "LinkedIn"; } }

        /// <summary>
        /// Initializes the LinkedIn OAuth client and wires the login button.
        /// The client is created per request because DNN portal settings, auth mode, and callback URL can vary by portal/page.
        /// </summary>
        protected override void OnInit(EventArgs e)
        {
            base.OnInit(e);
            loginButton.Click += LoginButton_Click;
            OAuthClient = new LinkedInOAuthClient(PortalId, Mode);
        }

        /// <summary>
        /// Sets localized UI text and completes a LinkedIn callback when LinkedIn redirects back with an authorization code.
        /// The callback is handled only on the initial page load to avoid double-processing on postback.
        /// </summary>
        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            loginButton.Text = L("loginButton.Text");
            if (!Page.IsPostBack && IsLinkedInCallback()) CompleteLinkedInCallback();
        }

        /// <summary>
        /// Supplies DNN's OAuth base class with the current LinkedIn user data when it asks for the authenticated external user.
        /// The raw profile is cached so AddCustomProperties can expose extra LinkedIn claims to the DNN registration/profile pipeline.
        /// </summary>
        protected override UserData GetCurrentUser()
        {
            var data = ((LinkedInOAuthClient)OAuthClient).GetCurrentUser();
            _currentProfile = data == null ? null : data.RawProfile;
            return data;
        }

        /// <summary>
        /// Adds LinkedIn-specific profile properties to DNN's registration property collection.
        /// Image download is intentionally not performed here because the user may not exist yet; the real Photo FileId is synchronized after account resolution.
        /// </summary>
        protected override void AddCustomProperties(NameValueCollection properties)
        {
            base.AddCustomProperties(properties);
            if (_currentProfile == null)
            {
                var data = ((LinkedInOAuthClient)OAuthClient).CurrentUser;
                _currentProfile = data == null ? null : data.RawProfile;
            }
            if (_currentProfile == null) return;
            var settings = LinkedInSettings.Load(PortalId);
            foreach (var item in LinkedInProfileMapper.BuildProfileProperties(_currentProfile, settings, string.Empty))
            {
                if (properties[item.Key] == null) properties.Add(item.Key, item.Value);
            }
        }

        /// <summary>
        /// Starts the LinkedIn authorization request from the button click.
        /// Exceptions here indicate a broken provider configuration or invalid redirect URI, so they remain logged as operational failures.
        /// </summary>
        private void LoginButton_Click(object sender, EventArgs e)
        {
            try
            {
                ((LinkedInOAuthClient)OAuthClient).BeginAuthorization(GetReturnUrlFromRequest(), BuildCallbackUrl());
            }
            catch (Exception ex)
            {
                Exceptions.LogException(ex);
                litMessage.Text = "<div class=\"dnnFormMessage dnnFormValidationSummary\">" + Server.HtmlEncode(string.Format(L("LoginFailed.Text"), ex.Message)) + "</div>";
            }
        }

        /// <summary>
        /// Exchanges LinkedIn's authorization code, resolves or creates the local DNN user, synchronizes profile fields, and signs the user in.
        /// Callback exceptions remain logged because they represent failed authentication and are needed for production incident diagnosis.
        /// </summary>
        private void CompleteLinkedInCallback()
        {
            try
            {
                var result = ((LinkedInOAuthClient)OAuthClient).CompleteCallback(Request.QueryString["code"], Request.QueryString["state"], Request.Url.AbsoluteUri);
                var settings = LinkedInSettings.Load(PortalId);
                var user = new LinkedInUserSyncService().FindOrCreateUser(result.UserInfo, settings, PortalSettings);
                _currentProfile = result.UserInfo;

                UserController.UserLogin(PortalSettings.PortalId, user, PortalSettings.PortalName, Request.UserHostAddress, true);
                Response.Redirect(GetSafeRedirectUrl(result.State == null ? null : result.State.returnUrl), false);
                Context.ApplicationInstance.CompleteRequest();
            }
            catch (Exception ex)
            {
                Exceptions.LogException(ex);
                litMessage.Text = "<div class=\"dnnFormMessage dnnFormValidationSummary\">" + Server.HtmlEncode(string.Format(L("CallbackFailed.Text"), ex.Message)) + "</div>";
            }
        }

        /// <summary>
        /// Builds the exact callback URL that LinkedIn must redirect to.
        /// OAuth response parameters are removed so repeated login attempts do not reuse stale code, state, or error values.
        /// </summary>
        private string BuildCallbackUrl()
        {
            string relativeUrl = null;

            try
            {
                if (PortalSettings != null && PortalSettings.LoginTabId > 0)
                {
                    relativeUrl = Globals.NavigateURL(PortalSettings.LoginTabId);
                }
            }
            catch
            {
                relativeUrl = null;
            }

            if (string.IsNullOrWhiteSpace(relativeUrl))
            {
                relativeUrl = Request.RawUrl;
            }

            var callback = new Uri(Request.Url, relativeUrl);
            var query = HttpUtility.ParseQueryString(callback.Query ?? string.Empty);
            query.Remove("code");
            query.Remove("state");
            query.Remove("error");
            query.Remove("error_description");
            query.Remove("error_uri");

            var builder = new UriBuilder(callback)
            {
                Query = query.Count == 0 ? string.Empty : query.ToString(),
                Fragment = string.Empty
            };

            if ((builder.Scheme == "https" && builder.Port == 443) ||
                (builder.Scheme == "http" && builder.Port == 80))
            {
                builder.Port = -1;
            }

            return builder.Uri.ToString();
        }

        /// <summary>
        /// Detects a LinkedIn authorization-code callback using the standard OAuth code parameter.
        /// </summary>
        private bool IsLinkedInCallback()
        {
            return !string.IsNullOrWhiteSpace(Request.QueryString["code"]);
        }

        /// <summary>
        /// Reads the optional DNN return URL from common casing variants used by DNN and custom templates.
        /// </summary>
        private string GetReturnUrlFromRequest()
        {
            var value = Request.QueryString["returnurl"] ?? Request.QueryString["ReturnUrl"] ?? Request.QueryString["returnUrl"];
            return string.IsNullOrWhiteSpace(value) ? string.Empty : HttpUtility.UrlDecode(value);
        }

        /// <summary>
        /// Sanitizes the post-login redirect target so LinkedIn login cannot be used as an open redirect to another host.
        /// Absolute URLs are accepted only when they point to the current request host.
        /// </summary>
        private string GetSafeRedirectUrl(string returnUrl)
        {
            if (string.IsNullOrWhiteSpace(returnUrl)) return "/";
            returnUrl = HttpUtility.UrlDecode(returnUrl);
            Uri absolute;
            if (Uri.TryCreate(returnUrl, UriKind.Absolute, out absolute))
            {
                if (!string.Equals(absolute.Host, Request.Url.Host, StringComparison.OrdinalIgnoreCase)) return "/";
                return absolute.PathAndQuery;
            }
            return returnUrl.StartsWith("/") ? returnUrl : "/";
        }

        /// <summary>
        /// Reads localized text and falls back to the resource key to avoid blank UI labels when a resource entry is missing.
        /// </summary>
        private string L(string key)
        {
            var value = Localization.GetString(key, LocalResourceFile);
            return string.IsNullOrWhiteSpace(value) ? key : value;
        }
    }
}
