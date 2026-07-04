using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Authentication;
using System.Text;
using System.Threading.Tasks;
using System.Web;
using DotNetNuke.Services.Authentication;
using DotNetNuke.Services.Authentication.OAuth;
using DotNetNuke.Services.Log.EventLog;
using Newtonsoft.Json;

namespace ANAJ.Identity.AuthProviders.LinkedIn.Components
{
    public class LinkedInOAuthClient : OAuthClientBase
    {
        private const string ProviderName = "LinkedIn";
        private const string PendingStateSessionKey = "ANAJ.LinkedIn.PendingState";
        private const string PendingRedirectSessionKey = "ANAJ.LinkedIn.PendingRedirectUri";
        private const string PendingStateCookieName = "ANAJ_LinkedIn_State";
        private const int RequestTimeoutSeconds = 30;
        private const string LinkedInDocumentedIssuer = "https://www.linkedin.com";
        private const string LinkedInObservedOAuthIssuer = "https://www.linkedin.com/oauth";

        private readonly int _portalId;
        private readonly AuthMode _mode;
        private readonly LinkedInSettings _settings;

        static LinkedInOAuthClient()
        {
            ConfigureNetworkStack();
        }

        public LinkedInOAuthClient(int portalId, AuthMode mode) : base(portalId, mode, ProviderName)
        {
            ConfigureNetworkStack();

            _portalId = portalId;
            _mode = mode;
            _settings = LinkedInSettings.Load(portalId);

            AuthorizationEndpoint = new Uri(_settings.AuthorizationEndpoint);
            TokenEndpoint = new Uri(_settings.TokenEndpoint);
            MeGraphEndpoint = new Uri(_settings.UserInfoEndpoint);
            TokenMethod = DotNetNuke.Services.Authentication.OAuth.HttpMethod.POST;
            Scope = HttpUtility.UrlEncode(_settings.Scope ?? string.Empty);
            AuthTokenName = "LinkedInUserToken";
            OAuthVersion = "2.0";

            LoadTokenCookie(string.Empty);
        }

        public LinkedInUserData CurrentUser { get; private set; }

        public override bool PrefixServiceToUserName { get { return false; } }
        public override bool AutoMatchExistingUsers { get { return true; } }

        public override AuthorisationResult Authorize()
        {
            var error = HttpContext.Current.Request.Params["error"];
            if (!string.IsNullOrEmpty(error))
            {
                Log("Authorization denied", "error=" + error + " | description=" + HttpContext.Current.Request.Params["error_description"]);
                return AuthorisationResult.Denied;
            }

            if (!HaveVerificationCode())
            {
                BeginAuthorization(null);
                return AuthorisationResult.RequestingCode;
            }

            return base.Authorize();
        }

        public void BeginAuthorization(string returnUrl)
        {
            BeginAuthorization(returnUrl, _settings.GetCallbackUrl(HttpContext.Current.Request.Url));
        }

        public void BeginAuthorization(string returnUrl, string callbackUrl)
        {
            ValidateRequiredSettings();

            callbackUrl = NormalizeAbsoluteUrl(string.IsNullOrWhiteSpace(callbackUrl)
                ? _settings.GetCallbackUrl(HttpContext.Current.Request.Url)
                : callbackUrl);
            ValidateLinkedInRedirectUri(callbackUrl);

            var stateValue = EncodeState(new LinkedInCallbackState
            {
                provider = ProviderName,
                mode = _mode == AuthMode.Register ? "register" : "login",
                returnUrl = returnUrl ?? string.Empty,
                nonce = Guid.NewGuid().ToString("N"),
                redirectUri = callbackUrl,
                issuedAtUtc = DateTime.UtcNow.ToString("o")
            });

            StorePendingState(stateValue, callbackUrl);

            var query = HttpUtility.ParseQueryString(string.Empty);
            query["response_type"] = "code";
            query["client_id"] = _settings.ClientId;
            query["redirect_uri"] = callbackUrl;
            query["scope"] = NormalizeScope(_settings.Scope);
            query["state"] = stateValue;

            Log("Authorization redirect",
                "endpoint=" + _settings.AuthorizationEndpoint +
                " | redirect_uri=" + callbackUrl +
                " | scope=" + NormalizeScope(_settings.Scope) +
                " | clientId=" + Mask(_settings.ClientId) +
                " | state=" + Mask(stateValue));

            var separator = _settings.AuthorizationEndpoint.Contains("?") ? "&" : "?";
            HttpContext.Current.Response.Redirect(_settings.AuthorizationEndpoint + separator + query, false);
        }

        public LinkedInAuthResult CompleteCallback(string code, string state, string currentCallbackUrl)
        {
            if (string.IsNullOrWhiteSpace(code))
            {
                throw new InvalidOperationException("LinkedIn authorization code is empty.");
            }

            var decodedState = DecodeAndValidateState(state);
            var redirectUri = NormalizeAbsoluteUrl(!string.IsNullOrWhiteSpace(decodedState.redirectUri)
                ? decodedState.redirectUri
                : _settings.GetCallbackUrl(new Uri(currentCallbackUrl)));

            Log("Callback accepted",
                "redirect_uri=" + redirectUri +
                " | state=" + Mask(state) +
                " | code=" + Mask(code));

            var token = ExchangeCodeForToken(code, redirectUri);
            var profile = ExtractUserInfoFromIdToken(token.id_token);

            if (profile == null || string.IsNullOrWhiteSpace(profile.sub))
            {
                profile = GetUserInfo(token.access_token);
            }
            else
            {
                Log("ID token profile accepted", "sub=" + Mask(profile.sub) + " | email=" + Mask(profile.email));
            }

            if (profile == null || string.IsNullOrWhiteSpace(profile.sub))
            {
                throw new InvalidOperationException("LinkedIn did not return a stable subject identifier.");
            }

            ClearPendingState();

            return new LinkedInAuthResult
            {
                AccessToken = token.access_token,
                IdToken = token.id_token,
                UserInfo = profile,
                State = decodedState
            };
        }

        public LinkedInUserData GetCurrentUser()
        {
            if (CurrentUser != null)
            {
                return CurrentUser;
            }

            LoadTokenCookie(string.Empty);
            if (!IsCurrentUserAuthorized())
            {
                return null;
            }

            var profile = GetUserInfo(AuthToken);
            CurrentUser = LinkedInProfileMapper.ToUserData(profile);
            return CurrentUser;
        }

        protected override string GetToken(string responseText)
        {
            var token = JsonConvert.DeserializeObject<LinkedInTokenResponse>(responseText);
            return token == null ? string.Empty : token.access_token;
        }

        protected override TimeSpan GetExpiry(string responseText)
        {
            var token = JsonConvert.DeserializeObject<LinkedInTokenResponse>(responseText);
            int seconds;
            return token != null && int.TryParse(token.expires_in, out seconds) && seconds > 0
                ? TimeSpan.FromSeconds(seconds)
                : TimeSpan.FromHours(1);
        }

        private LinkedInTokenResponse ExchangeCodeForToken(string code, string redirectUri)
        {
            var body = HttpUtility.ParseQueryString(string.Empty);
            body["grant_type"] = "authorization_code";
            body["code"] = code;
            body["redirect_uri"] = redirectUri;
            body["client_id"] = _settings.ClientId;
            body["client_secret"] = _settings.ClientSecret;

            Log("Token request", "endpoint=" + _settings.TokenEndpoint + " | form=" + FormSummary(body));

            var raw = SendForm(_settings.TokenEndpoint, body, "Token");

            Log("Token response", "length=" + (raw == null ? 0 : raw.Length) + " | " + Truncate(raw, 1600));

            var token = JsonConvert.DeserializeObject<LinkedInTokenResponse>(raw);
            if (token == null || string.IsNullOrWhiteSpace(token.access_token))
            {
                throw new InvalidOperationException("LinkedIn access token was not returned. Raw response: " + Truncate(raw, 1600));
            }

            return token;
        }

        private LinkedInUserInfo GetUserInfo(string accessToken)
        {
            try
            {
                LogNetworkDiagnostics(_settings.UserInfoEndpoint, "UserInfo");

                using (var client = CreateHttpClient())
                using (var request = new HttpRequestMessage(System.Net.Http.HttpMethod.Get, _settings.UserInfoEndpoint))
                {
                    request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
                    request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

                    Log("UserInfo request", "endpoint=" + _settings.UserInfoEndpoint);

                    using (var response = client.SendAsync(request).GetAwaiter().GetResult())
                    {
                        var raw = response.Content == null ? string.Empty : response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                        Log("UserInfo response", "status=" + (int)response.StatusCode + " " + response.ReasonPhrase + " | length=" + raw.Length + " | " + Truncate(raw, 1600));

                        if (!response.IsSuccessStatusCode)
                        {
                            throw new InvalidOperationException("LinkedIn userinfo request failed. Status=" + (int)response.StatusCode + " " + response.ReasonPhrase + ". Body=" + Truncate(raw, 1600));
                        }

                        return JsonConvert.DeserializeObject<LinkedInUserInfo>(raw);
                    }
                }
            }
            catch (Exception ex)
            {
                Log("UserInfo exception", Truncate(ex.ToString(), 4000));
                throw;
            }
        }

        private string SendForm(string url, NameValueCollection form, string purpose)
        {
            try
            {
                return SendFormWithHttpClient(url, form, purpose);
            }
            catch (Exception ex)
            {
                Log(purpose + " HTTP primary failed", Truncate(ex.ToString(), 4000));

                // Do not retry network/connectivity failures in the same callback request.
                // Retrying doubles the wait time and commonly turns a clean provider error
                // into a CDN/IIS 504. LinkedIn's token endpoint is a single official
                // endpoint, so a second transport path cannot fix blocked outbound access.
                if (IsNetworkOrTimeoutFailure(ex))
                {
                    throw new InvalidOperationException("LinkedIn token request failed before LinkedIn returned a response. This is an outbound network/TLS route problem from the web server to LinkedIn. " + ex.Message, ex);
                }

                try
                {
                    return SendFormWithHttpWebRequest(url, form, purpose + " fallback");
                }
                catch (Exception fallbackException)
                {
                    Log(purpose + " HTTP fallback failed", Truncate(fallbackException.ToString(), 4000));
                    throw new InvalidOperationException(
                        "LinkedIn token request failed. Primary=" + ex.Message + " | Fallback=" + fallbackException.Message,
                        fallbackException);
                }
            }
        }

        private string SendFormWithHttpClient(string url, NameValueCollection form, string purpose)
        {
            LogNetworkDiagnostics(url, purpose);

            using (var client = CreateHttpClient())
            using (var content = new FormUrlEncodedContent(ToPairs(form)))
            using (var request = new HttpRequestMessage(System.Net.Http.HttpMethod.Post, url))
            {
                request.Content = content;
                request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

                Log(purpose + " HTTP request",
                    "transport=HttpClient | method=POST | url=" + url +
                    " | contentType=application/x-www-form-urlencoded | accept=application/json" +
                    " | userAgent=ANAJ.LinkedInProvider/1.0 | form=" + FormSummary(form));

                using (var response = client.SendAsync(request).GetAwaiter().GetResult())
                {
                    var raw = response.Content == null ? string.Empty : response.Content.ReadAsStringAsync().GetAwaiter().GetResult();

                    Log(purpose + " HTTP response",
                        "transport=HttpClient | status=" + (int)response.StatusCode + " " + response.ReasonPhrase +
                        " | length=" + raw.Length + " | body=" + Truncate(raw, 2400));

                    if (!response.IsSuccessStatusCode)
                    {
                        throw new InvalidOperationException(
                            "LinkedIn token request failed. Status=" + (int)response.StatusCode + " " + response.ReasonPhrase +
                            ". Body=" + Truncate(raw, 2400));
                    }

                    return raw;
                }
            }
        }

        private string SendFormWithHttpWebRequest(string url, NameValueCollection form, string purpose)
        {
            LogNetworkDiagnostics(url, purpose + " fallback");

            var encoded = EncodeForm(form);
            var payload = Encoding.UTF8.GetBytes(encoded);

            var request = (HttpWebRequest)WebRequest.Create(url);
            request.Method = "POST";
            request.ContentType = "application/x-www-form-urlencoded";
            request.Accept = "application/json";
            request.UserAgent = "ANAJ.LinkedInProvider/1.0 (+https://anaj-group.com)";
            request.Timeout = RequestTimeoutSeconds * 1000;
            request.ReadWriteTimeout = RequestTimeoutSeconds * 1000;
            request.KeepAlive = false;
            request.AllowAutoRedirect = false;
            request.Proxy = null;
            request.ProtocolVersion = HttpVersion.Version11;
            request.ContentLength = payload.Length;
            request.ServicePoint.Expect100Continue = false;

            Log(purpose + " HTTP request",
                "transport=HttpWebRequest | method=POST | url=" + url +
                " | contentType=application/x-www-form-urlencoded | accept=application/json" +
                " | userAgent=ANAJ.LinkedInProvider/1.0 | form=" + FormSummary(form));

            try
            {
                using (var requestStream = request.GetRequestStream())
                {
                    requestStream.Write(payload, 0, payload.Length);
                }

                using (var response = (HttpWebResponse)request.GetResponse())
                using (var stream = response.GetResponseStream())
                using (var reader = new StreamReader(stream ?? Stream.Null, Encoding.UTF8))
                {
                    var raw = reader.ReadToEnd();
                    Log(purpose + " HTTP response",
                        "transport=HttpWebRequest | status=" + (int)response.StatusCode + " " + response.StatusDescription +
                        " | length=" + raw.Length + " | body=" + Truncate(raw, 2400));

                    return raw;
                }
            }
            catch (WebException webEx)
            {
                var responseText = ReadWebExceptionResponse(webEx);
                Log(purpose + " HTTP web exception",
                    "transport=HttpWebRequest | status=" + GetWebExceptionStatus(webEx) +
                    " | body=" + Truncate(responseText, 2400) +
                    " | exception=" + Truncate(webEx.ToString(), 3000));

                if (!string.IsNullOrWhiteSpace(responseText))
                {
                    throw new InvalidOperationException("LinkedIn token request failed. Body=" + Truncate(responseText, 2400), webEx);
                }

                throw;
            }
        }

        private LinkedInUserInfo ExtractUserInfoFromIdToken(string idToken)
        {
            if (string.IsNullOrWhiteSpace(idToken))
            {
                return null;
            }

            try
            {
                var parts = idToken.Split('.');
                if (parts.Length < 2)
                {
                    Log("ID token ignored", "Token is not a JWT.");
                    return null;
                }

                var payloadJson = Encoding.UTF8.GetString(Base64UrlDecode(parts[1]));
                var payload = JsonConvert.DeserializeObject<LinkedInIdTokenPayload>(payloadJson);
                if (payload == null)
                {
                    return null;
                }

                if (!IsValidLinkedInIssuer(payload.iss))
                {
                    throw new InvalidOperationException("LinkedIn ID token issuer is invalid: " + payload.iss);
                }

                if (!string.Equals(payload.aud, _settings.ClientId, StringComparison.Ordinal))
                {
                    throw new InvalidOperationException("LinkedIn ID token audience does not match the configured Client ID.");
                }

                var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                if (payload.exp > 0 && payload.exp < now)
                {
                    throw new InvalidOperationException("LinkedIn ID token is expired.");
                }

                if (string.IsNullOrWhiteSpace(payload.sub))
                {
                    return null;
                }

                return new LinkedInUserInfo
                {
                    sub = payload.sub,
                    name = payload.name,
                    given_name = payload.given_name,
                    family_name = payload.family_name,
                    picture = payload.picture,
                    email = payload.email,
                    email_verified = payload.email_verified,
                    locale = payload.locale
                };
            }
            catch (Exception ex)
            {
                Log("ID token parse failed", Truncate(ex.ToString(), 3000));
                throw;
            }
        }


        private static bool IsValidLinkedInIssuer(string issuer)
        {
            // LinkedIn's public OIDC documentation still lists https://www.linkedin.com
            // as the issuer, but production ID tokens can currently contain
            // https://www.linkedin.com/oauth. Accept only LinkedIn's exact known
            // issuer values so callback validation remains strict without rejecting
            // valid production tokens.
            return string.Equals(issuer, LinkedInDocumentedIssuer, StringComparison.OrdinalIgnoreCase)
                || string.Equals(issuer, LinkedInObservedOAuthIssuer, StringComparison.OrdinalIgnoreCase);
        }

        private static byte[] Base64UrlDecode(string value)
        {
            var padded = (value ?? string.Empty).Replace('-', '+').Replace('_', '/');
            switch (padded.Length % 4)
            {
                case 2: padded += "=="; break;
                case 3: padded += "="; break;
            }

            return Convert.FromBase64String(padded);
        }

        private static bool IsNetworkOrTimeoutFailure(Exception ex)
        {
            while (ex != null)
            {
                if (ex is HttpRequestException || ex is WebException || ex is TaskCanceledException || ex is IOException)
                {
                    return true;
                }

                ex = ex.InnerException;
            }

            return false;
        }

        private static HttpClient CreateHttpClient()
        {
            ConfigureNetworkStack();

            var handler = new HttpClientHandler
            {
                UseProxy = false,
                Proxy = null,
                UseCookies = false,
                AllowAutoRedirect = false
            };

            try
            {
                handler.SslProtocols = SslProtocols.Tls12;
            }
            catch
            {
                // Some .NET Framework builds do not allow setting SslProtocols here.
            }

            if (handler.SupportsAutomaticDecompression)
            {
                handler.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            }

            var client = new HttpClient(handler);
            client.Timeout = TimeSpan.FromSeconds(RequestTimeoutSeconds);
            client.DefaultRequestHeaders.Accept.Clear();
            client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            client.DefaultRequestHeaders.UserAgent.ParseAdd("ANAJ.LinkedInProvider/1.0 (+https://anaj-group.com)");
            client.DefaultRequestHeaders.ConnectionClose = true;
            return client;
        }

        private static void ConfigureNetworkStack()
        {
            // Enhanced TLS support for LinkedIn (TLS 1.2+ required)
            try
            {
                ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | SecurityProtocolType.Tls13;
            }
            catch
            {
                // Fallback for older .NET Framework
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072 | (SecurityProtocolType)12288; // Tls12 | Tls13
            }

            ServicePointManager.Expect100Continue = false;
            ServicePointManager.DefaultConnectionLimit = Math.Max(ServicePointManager.DefaultConnectionLimit, 64);

            // LinkedIn is behind modern CDN infrastructure. On some Windows/IIS
            // servers, synchronous CRL/OCSP checks can hang the callback request
            // before LinkedIn returns an OAuth response body. Keep the provider
            // aligned with default .NET behavior and avoid turning revocation
            // checks on globally from this module.
            ServicePointManager.CheckCertificateRevocationList = false;
        }

        private void ValidateRequiredSettings()
        {
            if (string.IsNullOrWhiteSpace(_settings.ClientId))
            {
                throw new InvalidOperationException("LinkedIn Client ID is empty.");
            }

            if (string.IsNullOrWhiteSpace(_settings.ClientSecret))
            {
                throw new InvalidOperationException("LinkedIn Client Secret is empty.");
            }

            if (string.IsNullOrWhiteSpace(_settings.AuthorizationEndpoint))
            {
                throw new InvalidOperationException("LinkedIn authorization endpoint is empty.");
            }

            if (string.IsNullOrWhiteSpace(_settings.TokenEndpoint))
            {
                throw new InvalidOperationException("LinkedIn token endpoint is empty.");
            }

            if (string.IsNullOrWhiteSpace(_settings.UserInfoEndpoint))
            {
                throw new InvalidOperationException("LinkedIn userinfo endpoint is empty.");
            }

            var scope = NormalizeScope(_settings.Scope);
            if (string.IsNullOrWhiteSpace(scope) || !ContainsScope(scope, "openid"))
            {
                throw new InvalidOperationException("LinkedIn OIDC scope must include 'openid'.");
            }

            if (!ContainsScope(scope, "profile"))
            {
                throw new InvalidOperationException("LinkedIn OIDC scope must include 'profile' to retrieve the member's lite profile.");
            }

            if (!ContainsScope(scope, "email"))
            {
                throw new InvalidOperationException("LinkedIn OIDC scope must include 'email' to retrieve the member's email address.");
            }
        }

        private static void ValidateLinkedInRedirectUri(string redirectUri)
        {
            Uri parsed;
            if (string.IsNullOrWhiteSpace(redirectUri) || !Uri.TryCreate(redirectUri, UriKind.Absolute, out parsed))
            {
                throw new InvalidOperationException("LinkedIn redirect_uri must be an absolute HTTPS URL.");
            }

            if (!string.Equals(parsed.Scheme, "https", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("LinkedIn redirect_uri must use HTTPS.");
            }

            if (!string.IsNullOrEmpty(parsed.Fragment))
            {
                throw new InvalidOperationException("LinkedIn redirect_uri must not contain a URL fragment.");
            }
        }

        private static bool ContainsScope(string scope, string required)
        {
            var parts = (scope ?? string.Empty).Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            foreach (var part in parts)
            {
                if (string.Equals(part, required, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            return false;
        }

        private void StorePendingState(string state, string redirectUri)
        {
            var context = HttpContext.Current;
            if (context == null)
            {
                return;
            }

            try
            {
                if (context.Session != null)
                {
                    context.Session[PendingStateSessionKey] = state;
                    context.Session[PendingRedirectSessionKey] = redirectUri;
                }
            }
            catch
            {
                // Session may be unavailable in some DNN host configurations.
            }

            try
            {
                var cookie = new HttpCookie(PendingStateCookieName, state)
                {
                    HttpOnly = true,
                    Secure = string.Equals(context.Request.Url.Scheme, "https", StringComparison.OrdinalIgnoreCase),
                    Expires = DateTime.UtcNow.AddMinutes(30)
                };

                context.Response.Cookies.Remove(PendingStateCookieName);
                context.Response.Cookies.Add(cookie);
            }
            catch
            {
                // Cookie fallback is best-effort only.
            }
        }

        private void ClearPendingState()
        {
            var context = HttpContext.Current;
            if (context == null)
            {
                return;
            }

            try
            {
                if (context.Session != null)
                {
                    context.Session.Remove(PendingStateSessionKey);
                    context.Session.Remove(PendingRedirectSessionKey);
                }
            }
            catch
            {
            }

            try
            {
                var expired = new HttpCookie(PendingStateCookieName, string.Empty)
                {
                    Expires = DateTime.UtcNow.AddDays(-1)
                };
                context.Response.Cookies.Add(expired);
            }
            catch
            {
            }
        }

        private LinkedInCallbackState DecodeAndValidateState(string state)
        {
            if (string.IsNullOrWhiteSpace(state))
            {
                throw new InvalidOperationException("LinkedIn callback state is empty.");
            }

            var decoded = DecodeState(state);
            if (decoded == null)
            {
                throw new InvalidOperationException("LinkedIn callback state is invalid.");
            }

            if (!string.Equals(decoded.provider, ProviderName, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException("LinkedIn callback state provider is invalid.");
            }

            var expected = GetPendingState();
            if (!string.IsNullOrWhiteSpace(expected) && !string.Equals(expected, state, StringComparison.Ordinal))
            {
                throw new InvalidOperationException("LinkedIn callback state does not match the original authorization request.");
            }

            return decoded;
        }

        private string GetPendingState()
        {
            var context = HttpContext.Current;
            if (context == null)
            {
                return null;
            }

            try
            {
                if (context.Session != null && context.Session[PendingStateSessionKey] != null)
                {
                    return Convert.ToString(context.Session[PendingStateSessionKey]);
                }
            }
            catch
            {
            }

            try
            {
                var cookie = context.Request.Cookies[PendingStateCookieName];
                return cookie == null ? null : cookie.Value;
            }
            catch
            {
                return null;
            }
        }

        private static IEnumerable<KeyValuePair<string, string>> ToPairs(NameValueCollection form)
        {
            foreach (var key in form.AllKeys)
            {
                if (key == null)
                {
                    continue;
                }

                yield return new KeyValuePair<string, string>(key, form[key] ?? string.Empty);
            }
        }

        private static string EncodeForm(NameValueCollection form)
        {
            var parts = new List<string>();
            foreach (var key in form.AllKeys)
            {
                if (key == null)
                {
                    continue;
                }

                parts.Add(Uri.EscapeDataString(key) + "=" + Uri.EscapeDataString(form[key] ?? string.Empty));
            }

            return string.Join("&", parts.ToArray());
        }

        private string EncodeState(LinkedInCallbackState state)
        {
            var json = JsonConvert.SerializeObject(state);
            return HttpServerUtility.UrlTokenEncode(Encoding.UTF8.GetBytes(json));
        }

        private LinkedInCallbackState DecodeState(string state)
        {
            try
            {
                var bytes = HttpServerUtility.UrlTokenDecode(state);
                return bytes == null ? null : JsonConvert.DeserializeObject<LinkedInCallbackState>(Encoding.UTF8.GetString(bytes));
            }
            catch (Exception ex)
            {
                Log("State decode failed", Truncate(ex.ToString(), 2000));
                return null;
            }
        }

        private void LogNetworkDiagnostics(string url, string purpose)
        {
            if (!_settings.EnableDebugLog)
            {
                return;
            }

            try
            {
                var uri = new Uri(url);
                var addresses = Dns.GetHostAddresses(uri.Host);
                var ipList = new List<string>();
                foreach (var address in addresses)
                {
                    ipList.Add(address.ToString());
                }

                string proxyText = "none";
                try
                {
                    var proxy = WebRequest.DefaultWebProxy;
                    if (proxy != null)
                    {
                        var proxyUri = proxy.GetProxy(uri);
                        proxyText = proxyUri == null ? "none" : proxyUri.ToString();
                    }
                }
                catch (Exception proxyEx)
                {
                    proxyText = "proxy-check-failed: " + proxyEx.Message;
                }

                Log(purpose + " Network diagnostics",
                    "host=" + uri.Host +
                    " | dns=" + string.Join(",", ipList.ToArray()) +
                    " | defaultProxy=" + proxyText +
                    " | http_proxy=" + (Environment.GetEnvironmentVariable("HTTP_PROXY") ?? string.Empty) +
                    " | https_proxy=" + (Environment.GetEnvironmentVariable("HTTPS_PROXY") ?? string.Empty) +
                    " | useProxy=false | tls=Tls12 | timeout=" + RequestTimeoutSeconds + "s" +
                    " | revocationCheck=false");
            }
            catch (Exception ex)
            {
                Log(purpose + " Network diagnostics failed", Truncate(ex.ToString(), 2000));
            }
        }

        private void Log(string title, string message)
        {
            if (!_settings.EnableDebugLog)
            {
                return;
            }

            EventLogController.Instance.AddLog("LinkedIn Authentication - " + title, message ?? string.Empty, EventLogController.EventLogType.ADMIN_ALERT);
        }

        private static string ReadWebExceptionResponse(WebException webEx)
        {
            try
            {
                if (webEx == null || webEx.Response == null)
                {
                    return string.Empty;
                }

                using (var response = webEx.Response)
                using (var stream = response.GetResponseStream())
                using (var reader = new StreamReader(stream ?? Stream.Null, Encoding.UTF8))
                {
                    return reader.ReadToEnd();
                }
            }
            catch
            {
                return string.Empty;
            }
        }

        private static string GetWebExceptionStatus(WebException webEx)
        {
            if (webEx == null)
            {
                return string.Empty;
            }

            var response = webEx.Response as HttpWebResponse;
            return response == null ? webEx.Status.ToString() : ((int)response.StatusCode + " " + response.StatusDescription);
        }

        private static string FormSummary(NameValueCollection form)
        {
            if (form == null || form.Count == 0)
            {
                return string.Empty;
            }

            var parts = new List<string>();
            foreach (var key in form.AllKeys)
            {
                if (key == null)
                {
                    continue;
                }

                var value = string.Equals(key, "client_secret", StringComparison.OrdinalIgnoreCase) ? Mask(form[key]) : form[key];
                if (string.Equals(key, "code", StringComparison.OrdinalIgnoreCase))
                {
                    value = Mask(value);
                }

                parts.Add(key + "=" + value);
            }

            return string.Join(" | ", parts.ToArray());
        }

        private static string Mask(string value)
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                return string.Empty;
            }

            return value.Length <= 6 ? "***" : value.Substring(0, 3) + "***" + value.Substring(value.Length - 3);
        }

        private static string Truncate(string value, int max)
        {
            if (string.IsNullOrEmpty(value) || value.Length <= max)
            {
                return value;
            }

            return value.Substring(0, max) + "...";
        }

        private static string NormalizeScope(string scope)
        {
            return string.Join(" ", (scope ?? string.Empty).Split(new[] { ' ', '\r', '\n', '\t' }, StringSplitOptions.RemoveEmptyEntries));
        }

        private static string NormalizeAbsoluteUrl(string url)
        {
            if (string.IsNullOrWhiteSpace(url))
            {
                return string.Empty;
            }

            Uri uri;
            if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out uri))
            {
                return url.Trim();
            }

            var builder = new UriBuilder(uri) { Fragment = string.Empty };

            if ((builder.Scheme == "https" && builder.Port == 443) ||
                (builder.Scheme == "http" && builder.Port == 80))
            {
                builder.Port = -1;
            }

            return builder.Uri.ToString();
        }
    }
}
