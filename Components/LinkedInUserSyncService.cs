using System;
using System.Linq;
using DotNetNuke.Entities.Portals;
using DotNetNuke.Entities.Profile;
using DotNetNuke.Entities.Users;
using DotNetNuke.Security.Membership;
using DotNetNuke.Security.Roles;

namespace ANAJ.Identity.AuthProviders.LinkedIn.Components
{
    /// <summary>
    /// Synchronizes a verified LinkedIn profile with a local DNN user account.
    /// The service keeps identity matching, account creation, profile mapping, image sync, and default role assignment in one place so the login control stays thin.
    /// </summary>
    public class LinkedInUserSyncService
    {
        /// <summary>
        /// Finds an existing DNN user by the configured LinkedIn username strategy, optionally links by verified email, or creates a new user when allowed.
        /// Profile synchronization is intentionally executed after the user exists because DNN profile photos must reference a registered DNN FileId.
        /// </summary>
        public UserInfo FindOrCreateUser(LinkedInUserInfo profile, LinkedInSettings settings, PortalSettings portalSettings)
        {
            if (profile == null) throw new InvalidOperationException("LinkedIn profile is empty.");
            if (string.IsNullOrWhiteSpace(profile.sub)) throw new InvalidOperationException("LinkedIn subject identifier is empty.");

            var username = LinkedInProfileMapper.BuildUsername(profile, settings);
            var user = UserController.GetUserByName(portalSettings.PortalId, username);

            if (user == null && settings.AutoLinkByEmail && !string.IsNullOrWhiteSpace(profile.email))
            {
                if (!settings.RequireVerifiedEmailForAutoLink || profile.email_verified)
                {
                    user = UserController.GetUserByEmail(portalSettings.PortalId, profile.email.Trim());
                }
            }

            if (user == null)
            {
                if (!settings.AutoCreateUser) throw new InvalidOperationException("User does not exist and AutoCreateUser is disabled.");
                user = CreateUser(profile, username, portalSettings);
            }

            if (settings.SyncProfileOnLogin)
            {
                ApplyUserFields(user, profile);
                ApplyProfileFields(user, profile, settings);
                UserController.UpdateUser(portalSettings.PortalId, user);
                ProfileController.UpdateUserProfile(user);
            }

            AddRoles(user, settings.DefaultRoleName, portalSettings);
            return user;
        }

        /// <summary>
        /// Creates the minimum valid DNN user for an external login.
        /// A generated password is used because the user authenticates through LinkedIn, while DNN still requires membership data to create the account.
        /// </summary>
        private static UserInfo CreateUser(LinkedInUserInfo profile, string username, PortalSettings portalSettings)
        {
            var user = new UserInfo
            {
                PortalID = portalSettings.PortalId,
                Username = username,
                Email = profile.email ?? (username + "@linkedin.local"),
                FirstName = profile.given_name ?? string.Empty,
                LastName = profile.family_name ?? string.Empty,
                DisplayName = profile.name ?? ((profile.given_name ?? string.Empty) + " " + (profile.family_name ?? string.Empty)).Trim(),
                Membership = new UserMembership
                {
                    Approved = true,
                    CreatedDate = DateTime.Now,
                    Password = UserController.GeneratePassword(16)
                }
            };

            var status = UserController.CreateUser(ref user);
            if (status != UserCreateStatus.Success) throw new InvalidOperationException("DNN user creation failed: " + status);
            return user;
        }

        /// <summary>
        /// Updates DNN core user fields from LinkedIn claims only when LinkedIn provides non-empty values.
        /// This prevents an incomplete LinkedIn response from erasing existing profile data.
        /// </summary>
        private static void ApplyUserFields(UserInfo user, LinkedInUserInfo profile)
        {
            if (!string.IsNullOrWhiteSpace(profile.given_name)) user.FirstName = profile.given_name;
            if (!string.IsNullOrWhiteSpace(profile.family_name)) user.LastName = profile.family_name;
            if (!string.IsNullOrWhiteSpace(profile.name)) user.DisplayName = profile.name;
            if (!string.IsNullOrWhiteSpace(profile.email)) user.Email = profile.email.Trim();
        }

        /// <summary>
        /// Applies configurable DNN profile mappings and handles the special DNN Photo field safely.
        /// DNN stores Photo as the numeric FileId string of a file in its file system, so the LinkedIn picture URL is downloaded first and never written directly to Photo.
        /// </summary>
        private static void ApplyProfileFields(UserInfo user, LinkedInUserInfo profile, LinkedInSettings settings)
        {
            var downloadedPictureFileId = string.Empty;
            if (LinkedInProfileMapper.ShouldDownloadPicture(settings))
            {
                try
                {
                    downloadedPictureFileId = LinkedInProfileImageService.DownloadToUserFolder(user, profile);
                }
                catch (Exception ex)
                {
                    // Profile image sync is optional and must not block sign-in; log details only in debug mode.
                    LinkedInDiagnostics.LogDebugException(settings, ex);
                }
            }

            int photoFileId;
            if (int.TryParse(downloadedPictureFileId, out photoFileId) && photoFileId > 0)
            {
                // DNN 10 exposes UserProfile.Photo as a string property, but the value must still be the numeric FileId text.
                user.Profile.Photo = downloadedPictureFileId;
            }

            foreach (var item in LinkedInProfileMapper.BuildProfileProperties(profile, settings, downloadedPictureFileId))
            {
                if (string.Equals(item.Key, "Photo", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                user.Profile.SetProfileProperty(item.Key, item.Value);
            }
        }

        /// <summary>
        /// Adds configured default roles after the account is resolved.
        /// Role assignment is idempotent from the authentication flow perspective and ignored when a configured role no longer exists.
        /// </summary>
        private static void AddRoles(UserInfo user, string roleNames, PortalSettings portalSettings)
        {
            if (user == null || string.IsNullOrWhiteSpace(roleNames)) return;
            foreach (var roleName in roleNames.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries).Select(r => r.Trim()).Where(r => r.Length > 0))
            {
                var role = RoleController.Instance.GetRoleByName(portalSettings.PortalId, roleName);
                if (role == null) continue;
                RoleController.Instance.AddUserRole(portalSettings.PortalId, user.UserID, role.RoleID, RoleStatus.Approved, false, DateTime.UtcNow, DateTime.MaxValue);
            }
        }
    }
}
