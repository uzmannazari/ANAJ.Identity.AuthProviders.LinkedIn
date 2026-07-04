using System;
using System.IO;
using System.Net;
using DotNetNuke.Entities.Users;
using DotNetNuke.Services.FileSystem;

namespace ANAJ.Identity.AuthProviders.LinkedIn.Components
{
    /// <summary>
    /// Downloads LinkedIn profile images into the user's DNN folder and registers them in DNN's file system.
    /// DNN profile photos must be local FileId values, so this service converts LinkedIn's remote picture URL into a valid DNN file reference.
    /// </summary>
    internal static class LinkedInProfileImageService
    {
        private const int MaxImageBytes = 5 * 1024 * 1024;

        /// <summary>
        /// Downloads the LinkedIn picture over HTTPS, stores it in the DNN user folder, and returns the registered FileId as text.
        /// The method returns an empty string for unsupported or unsafe inputs so optional image synchronization never blocks authentication.
        /// </summary>
        public static string DownloadToUserFolder(UserInfo user, LinkedInUserInfo profile)
        {
            if (user == null || profile == null || string.IsNullOrWhiteSpace(profile.picture)) return string.Empty;

            Uri pictureUri;
            if (!Uri.TryCreate(profile.picture.Trim(), UriKind.Absolute, out pictureUri)) return string.Empty;
            if (!string.Equals(pictureUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return string.Empty;

            byte[] bytes;
            string contentType;
            using (var client = new WebClient())
            {
                client.Headers[HttpRequestHeader.UserAgent] = "ANAJ.Identity.LinkedIn/1.0";
                bytes = client.DownloadData(pictureUri);
                contentType = client.ResponseHeaders[HttpResponseHeader.ContentType] ?? string.Empty;
            }

            if (bytes == null || bytes.Length == 0 || bytes.Length > MaxImageBytes) return string.Empty;

            var extension = GetSafeExtension(contentType, pictureUri.AbsolutePath);
            var fileName = "linkedin-profile-" + user.UserID + extension;
            var folder = FolderManager.Instance.GetUserFolder(user);
            if (folder == null) return string.Empty;

            using (var stream = new MemoryStream(bytes))
            {
                var file = FileManager.Instance.AddFile(folder, fileName, stream, true);
                return file == null ? string.Empty : file.FileId.ToString();
            }
        }

        /// <summary>
        /// Chooses a safe image extension from LinkedIn's content type first and falls back to the URL path only for known image formats.
        /// This avoids writing arbitrary remote file extensions into the DNN file system.
        /// </summary>
        private static string GetSafeExtension(string contentType, string path)
        {
            var ct = (contentType ?? string.Empty).Split(';')[0].Trim().ToLowerInvariant();
            if (ct == "image/jpeg" || ct == "image/jpg") return ".jpg";
            if (ct == "image/png") return ".png";
            if (ct == "image/gif") return ".gif";
            if (ct == "image/webp") return ".webp";

            var ext = Path.GetExtension(path ?? string.Empty);
            if (string.Equals(ext, ".jpeg", StringComparison.OrdinalIgnoreCase)) return ".jpg";
            if (string.Equals(ext, ".jpg", StringComparison.OrdinalIgnoreCase)) return ".jpg";
            if (string.Equals(ext, ".png", StringComparison.OrdinalIgnoreCase)) return ".png";
            if (string.Equals(ext, ".gif", StringComparison.OrdinalIgnoreCase)) return ".gif";
            if (string.Equals(ext, ".webp", StringComparison.OrdinalIgnoreCase)) return ".webp";

            return ".jpg";
        }
    }
}
