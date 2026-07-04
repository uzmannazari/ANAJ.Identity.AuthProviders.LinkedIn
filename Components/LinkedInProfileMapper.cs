using System;
using System.Collections.Generic;
using Newtonsoft.Json;

namespace ANAJ.Identity.AuthProviders.LinkedIn.Components
{
    /// <summary>
    /// Converts LinkedIn OIDC claims into DNN-friendly username and profile mapping values.
    /// Keeping this logic isolated makes the supported LinkedIn claim names explicit and prevents remote-only values from being written into DNN special fields incorrectly.
    /// </summary>
    public static class LinkedInProfileMapper
    {
        /// <summary>
        /// Creates the DNN OAuth user data wrapper expected by OAuthLoginBase.
        /// The raw LinkedIn profile is preserved so later profile synchronization can use claims that DNN's base OAuth model does not expose.
        /// </summary>
        public static LinkedInUserData ToUserData(LinkedInUserInfo profile)
        {
            var username = BuildUsername(profile, LinkedInSettings.Defaults());
            return new LinkedInUserData
            {
                Id = username,
                UserName = username,
                Name = profile == null ? string.Empty : profile.name,
                RawProfile = profile
            };
        }

        /// <summary>
        /// Builds a stable DNN username from either the LinkedIn subject or the verified email strategy selected in settings.
        /// The LinkedIn subject is prefixed to avoid collisions with normal DNN usernames when email mode is not used.
        /// </summary>
        public static string BuildUsername(LinkedInUserInfo profile, LinkedInSettings settings)
        {
            if (profile == null) return string.Empty;
            if (settings == null) settings = LinkedInSettings.Defaults();
            if (string.Equals(settings.UsernameMode, "LinkedInId", StringComparison.OrdinalIgnoreCase)) return "linkedin-" + Normalize(profile.sub);
            if (!string.IsNullOrWhiteSpace(profile.email)) return profile.email.Trim().ToLowerInvariant();
            return "linkedin-" + Normalize(profile.sub);
        }

        /// <summary>
        /// Produces mapped DNN profile properties based on the administrator's mapping JSON.
        /// The DNN Photo field is special-cased because it must receive the downloaded DNN FileId, not LinkedIn's external picture URL.
        /// </summary>
        public static IEnumerable<KeyValuePair<string, string>> BuildProfileProperties(LinkedInUserInfo profile, LinkedInSettings settings, string downloadedPictureFileId)
        {
            if (settings == null) settings = LinkedInSettings.Defaults();

            var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { "sub", profile == null ? string.Empty : profile.sub },
                { "name", profile == null ? string.Empty : profile.name },
                { "given_name", profile == null ? string.Empty : profile.given_name },
                { "family_name", profile == null ? string.Empty : profile.family_name },
                { "picture", profile == null ? string.Empty : profile.picture },
                { "picture_url", profile == null ? string.Empty : profile.picture },
                { "downloaded_picture", downloadedPictureFileId ?? string.Empty },
                { "email", profile == null ? string.Empty : profile.email },
                { "email_verified", profile != null && profile.email_verified ? "true" : "false" },
                { "locale", profile == null ? string.Empty : profile.locale },
                { "externalVerified", "true" },
                { "authProvider", "LinkedIn" }
            };

            Dictionary<string, string> mappings;
            try { mappings = JsonConvert.DeserializeObject<Dictionary<string, string>>(settings.ProfileMappingJson ?? "{}"); }
            catch { mappings = new Dictionary<string, string>(); }

            foreach (var map in mappings)
            {
                string value;
                if (values.TryGetValue(map.Value, out value) && !string.IsNullOrWhiteSpace(value))
                {
                    if (string.Equals(map.Key, "Photo", StringComparison.OrdinalIgnoreCase))
                    {
                        int fileId;
                        if (!int.TryParse(downloadedPictureFileId, out fileId) || fileId <= 0)
                        {
                            continue;
                        }

                        value = downloadedPictureFileId;
                    }

                    yield return new KeyValuePair<string, string>(map.Key, value);
                }
            }
        }

        /// <summary>
        /// Finds which DNN profile field currently receives a given LinkedIn source claim.
        /// Settings.ascx uses this to restore the selected dropdown values without duplicating JSON parsing logic in the UI.
        /// </summary>
        public static string GetMappedTargetForSource(LinkedInSettings settings, string sourceKey)
        {
            if (settings == null || string.IsNullOrWhiteSpace(sourceKey)) return string.Empty;

            Dictionary<string, string> mappings;
            try { mappings = JsonConvert.DeserializeObject<Dictionary<string, string>>(settings.ProfileMappingJson ?? "{}"); }
            catch { return string.Empty; }

            foreach (var mapping in mappings)
            {
                if (string.Equals(mapping.Value, sourceKey, StringComparison.OrdinalIgnoreCase))
                    return mapping.Key;
            }

            return string.Empty;
        }

        /// <summary>
        /// Determines whether the LinkedIn picture must be downloaded during profile synchronization.
        /// This is only needed when a mapping targets DNN's Photo field or explicitly asks for the downloaded_picture source.
        /// </summary>
        public static bool ShouldDownloadPicture(LinkedInSettings settings)
        {
            if (settings == null) return false;

            Dictionary<string, string> mappings;
            try { mappings = JsonConvert.DeserializeObject<Dictionary<string, string>>(settings.ProfileMappingJson ?? "{}"); }
            catch { return false; }

            foreach (var mapping in mappings)
            {
                if (string.Equals(mapping.Value, "downloaded_picture", StringComparison.OrdinalIgnoreCase)) return true;
                if (string.Equals(mapping.Key, "Photo", StringComparison.OrdinalIgnoreCase)
                    && string.Equals(mapping.Value, "picture", StringComparison.OrdinalIgnoreCase)) return true;
            }

            return false;
        }

        /// <summary>
        /// Normalizes external identifiers so generated DNN usernames are predictable and safe for repeated logins.
        /// </summary>
        private static string Normalize(string value)
        {
            if (string.IsNullOrWhiteSpace(value)) return string.Empty;
            return value.Trim().Replace(" ", string.Empty).ToLowerInvariant();
        }
    }
}
