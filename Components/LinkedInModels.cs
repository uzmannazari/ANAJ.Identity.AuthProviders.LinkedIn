using System.Runtime.Serialization;
using DotNetNuke.Services.Authentication.OAuth;

namespace ANAJ.Identity.AuthProviders.LinkedIn.Components
{
    public class LinkedInTokenResponse
    {
        public string access_token { get; set; }
        public string expires_in { get; set; }
        public string id_token { get; set; }
        public string scope { get; set; }
        public string token_type { get; set; }
    }


    public class LinkedInIdTokenPayload
    {
        public string iss { get; set; }
        public string sub { get; set; }
        public string aud { get; set; }
        public long iat { get; set; }
        public long exp { get; set; }
        public string name { get; set; }
        public string given_name { get; set; }
        public string family_name { get; set; }
        public string picture { get; set; }
        public string email { get; set; }
        public bool email_verified { get; set; }
        public string locale { get; set; }
    }

    public class LinkedInUserInfo    {
        public string sub { get; set; }
        public string name { get; set; }
        public string given_name { get; set; }
        public string family_name { get; set; }
        public string picture { get; set; }
        public string email { get; set; }
        public bool email_verified { get; set; }
        public string locale { get; set; }
    }

    public class LinkedInCallbackState
    {
        public string provider { get; set; }
        public string mode { get; set; }
        public string returnUrl { get; set; }
        public string nonce { get; set; }
        public string redirectUri { get; set; }
        public string issuedAtUtc { get; set; }
    }

    public class LinkedInAuthResult
    {
        public string AccessToken { get; set; }
        public string IdToken { get; set; }
        public LinkedInUserInfo UserInfo { get; set; }
        public LinkedInCallbackState State { get; set; }
    }

    [DataContract]
    public class LinkedInUserData : UserData
    {
        public LinkedInUserInfo RawProfile { get; set; }

        public override string FirstName
        {
            get { return RawProfile == null ? string.Empty : RawProfile.given_name; }
            set { }
        }

        public override string LastName
        {
            get { return RawProfile == null ? string.Empty : RawProfile.family_name; }
            set { }
        }

        public override string Email
        {
            get { return RawProfile == null ? base.Email : (RawProfile.email ?? base.Email); }
            set { base.Email = value; }
        }

        public override string DisplayName
        {
            get { return RawProfile == null ? base.DisplayName : (RawProfile.name ?? ((FirstName ?? string.Empty) + " " + (LastName ?? string.Empty)).Trim()); }
            set { }
        }
    }
}
