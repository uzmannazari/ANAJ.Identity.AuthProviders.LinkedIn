using System;
using System.Collections.Generic;
using System.Linq;
using System.Web;
using System.Web.UI.WebControls;
using ANAJ.Identity.AuthProviders.LinkedIn.Components;
using DotNetNuke.Entities.Profile;
using DotNetNuke.Security.Roles;
using DotNetNuke.Services.Authentication.OAuth;
using DotNetNuke.Services.Exceptions;
using DotNetNuke.Services.Localization;
using Newtonsoft.Json;

namespace ANAJ.Identity.AuthProviders.LinkedIn
{
    /// <summary>
    /// DNN authentication provider settings control for LinkedIn.
    /// It stores provider-specific options in portal settings while the shared client id/secret remain managed by DNN's OAuth configuration.
    /// </summary>
    public partial class Settings : OAuthSettingsBase
    {
        /// <summary>
        /// Connects one LinkedIn source claim to one DNN profile-field dropdown.
        /// This keeps mapping serialization generic and avoids hard-coding every row twice.
        /// </summary>
        private sealed class MappingRow { public DropDownList Target { get; set; } public string SourceKey { get; set; } }

        protected override string AuthSystemApplicationName { get { return "LinkedIn"; } }

        /// <summary>
        /// Rebinds selectable role/profile lists on each load so DNN admin changes are immediately visible.
        /// Saved values are applied only on the initial load to avoid overwriting posted admin changes.
        /// </summary>
        protected override void OnLoad(EventArgs e)
        {
            base.OnLoad(e);
            BindSelectableLists();
            if (!Page.IsPostBack) BindLinkedInSettings();
        }

        /// <summary>
        /// Persists LinkedIn-specific settings after DNN's base OAuth settings have saved the client id and secret.
        /// Save failures are considered operationally important because an invalid auth configuration can break login.
        /// </summary>
        public override void UpdateSettings()
        {
            base.UpdateSettings();
            try
            {
                var s = LinkedInSettings.Load(PortalId);
                s.AuthorizationEndpoint = txtAuthorizationEndpoint.Text.Trim();
                s.TokenEndpoint = txtTokenEndpoint.Text.Trim();
                s.UserInfoEndpoint = txtUserInfoEndpoint.Text.Trim();
                s.Scope = txtScope.Text.Trim();
                s.CallbackUrl = txtCallbackUrl.Text.Trim();
                s.UsernameMode = ddlUsernameMode.SelectedValue;
                s.AutoCreateUser = chkAutoCreateUser.Checked;
                s.AutoLinkByEmail = chkAutoLinkByEmail.Checked;
                s.RequireVerifiedEmailForAutoLink = chkRequireVerifiedEmailForAutoLink.Checked;
                s.SyncProfileOnLogin = chkSyncProfileOnLogin.Checked;
                s.DefaultRoleName = SelectedValues(chkDefaultRoles);
                s.ProfileMappingJson = BuildProfileMappingJson();
                s.EnableDebugLog = chkEnableDebugLog.Checked;
                s.SaveAdditional(PortalId);
                litResult.Text = "<div class=\"dnnFormMessage dnnFormSuccess\">" + HttpUtility.HtmlEncode(L("SettingsSaved.Text")) + "</div>";
            }
            catch (Exception ex)
            {
                Exceptions.LogException(ex);
                litResult.Text = "<div class=\"dnnFormMessage dnnFormValidationSummary\">" + HttpUtility.HtmlEncode(string.Format(L("SettingsSaveFailed.Text"), ex.Message)) + "</div>";
            }
        }

        /// <summary>
        /// Loads the current portal configuration into the settings UI.
        /// This mirrors LinkedInSettings.Load so the displayed values always match the effective runtime configuration.
        /// </summary>
        private void BindLinkedInSettings()
        {
            var s = LinkedInSettings.Load(PortalId);
            txtAuthorizationEndpoint.Text = s.AuthorizationEndpoint;
            txtTokenEndpoint.Text = s.TokenEndpoint;
            txtUserInfoEndpoint.Text = s.UserInfoEndpoint;
            txtScope.Text = s.Scope;
            txtCallbackUrl.Text = s.CallbackUrl;
            if (ddlUsernameMode.Items.FindByValue(s.UsernameMode) != null) ddlUsernameMode.SelectedValue = s.UsernameMode;
            chkAutoCreateUser.Checked = s.AutoCreateUser;
            chkAutoLinkByEmail.Checked = s.AutoLinkByEmail;
            chkRequireVerifiedEmailForAutoLink.Checked = s.RequireVerifiedEmailForAutoLink;
            chkSyncProfileOnLogin.Checked = s.SyncProfileOnLogin;
            SelectValues(chkDefaultRoles, s.DefaultRoleName);
            ApplyProfileMappingJson(s.ProfileMappingJson);
            chkEnableDebugLog.Checked = s.EnableDebugLog;
        }

        /// <summary>
        /// Builds all dynamic dropdown data before saved settings are applied.
        /// DNN profile definitions and roles can differ per portal, so they are resolved from the active portal.
        /// </summary>
        private void BindSelectableLists()
        {
            BindRoleCheckBoxList(chkDefaultRoles);
            var profileItems = GetProfileFieldItems();
            foreach (var row in GetMappingRows()) BindProfileDropDown(row.Target, profileItems);
        }

        /// <summary>
        /// Populates default-role choices from the portal roles collection.
        /// Role binding errors are non-critical for sign-in and are logged only when debug logging is enabled.
        /// </summary>
        private void BindRoleCheckBoxList(CheckBoxList list)
        {
            list.Items.Clear();
            try
            {
                foreach (var role in RoleController.Instance.GetRoles(PortalId).Cast<RoleInfo>().Where(r => r != null && !string.IsNullOrWhiteSpace(r.RoleName)).OrderBy(r => r.RoleName))
                    list.Items.Add(new ListItem(role.RoleName, role.RoleName));
            }
            catch (Exception ex) { LinkedInDiagnostics.LogDebugException(PortalId, ex); }
        }

        /// <summary>
        /// Returns the portal's profile properties as dropdown items for LinkedIn claim mapping.
        /// Failures are recoverable because an admin can still save non-profile settings, so details are debug-only.
        /// </summary>
        private List<ListItem> GetProfileFieldItems()
        {
            var result = new List<ListItem> { new ListItem(L("SelectProfileField.Text"), string.Empty) };
            try
            {
                foreach (ProfilePropertyDefinition property in ProfileController.GetPropertyDefinitionsByPortal(PortalId))
                {
                    if (property == null || string.IsNullOrWhiteSpace(property.PropertyName)) continue;
                    var text = string.IsNullOrWhiteSpace(property.PropertyCategory) ? property.PropertyName : property.PropertyCategory + " / " + property.PropertyName;
                    result.Add(new ListItem(text, property.PropertyName));
                }
            }
            catch (Exception ex) { LinkedInDiagnostics.LogDebugException(PortalId, ex); }
            return result;
        }

        /// <summary>
        /// Defines the supported LinkedIn OIDC claims and internal synthetic values available for DNN profile mapping.
        /// Keeping the rows here makes the UI and JSON serialization use the same source list.
        /// </summary>
        private IEnumerable<MappingRow> GetMappingRows()
        {
            yield return new MappingRow { Target = ddlMapLinkedInId, SourceKey = "sub" };
            yield return new MappingRow { Target = ddlMapFirstName, SourceKey = "given_name" };
            yield return new MappingRow { Target = ddlMapLastName, SourceKey = "family_name" };
            yield return new MappingRow { Target = ddlMapDisplayName, SourceKey = "name" };
            yield return new MappingRow { Target = ddlMapEmail, SourceKey = "email" };
            yield return new MappingRow { Target = ddlMapEmailVerified, SourceKey = "email_verified" };
            yield return new MappingRow { Target = ddlMapLocale, SourceKey = "locale" };
            yield return new MappingRow { Target = ddlMapPicture, SourceKey = "downloaded_picture" };
            yield return new MappingRow { Target = ddlMapPictureUrl, SourceKey = "picture_url" };
            yield return new MappingRow { Target = ddlMapAuthProvider, SourceKey = "authProvider" };
            yield return new MappingRow { Target = ddlMapExternalVerified, SourceKey = "externalVerified" };
        }

        /// <summary>
        /// Serializes selected DNN profile targets to LinkedIn source keys.
        /// Duplicate target fields are ignored so a DNN profile property receives only one value during sync.
        /// </summary>
        private string BuildProfileMappingJson()
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var row in GetMappingRows())
            {
                if (!string.IsNullOrWhiteSpace(row.Target.SelectedValue) && !map.ContainsKey(row.Target.SelectedValue))
                    map[row.Target.SelectedValue] = row.SourceKey;
            }
            return JsonConvert.SerializeObject(map);
        }

        /// <summary>
        /// Restores dropdown selections from the saved mapping JSON.
        /// Invalid or deleted DNN profile fields are ignored to keep the settings page loadable after portal profile changes.
        /// </summary>
        private void ApplyProfileMappingJson(string json)
        {
            Dictionary<string, string> map;
            try { map = JsonConvert.DeserializeObject<Dictionary<string, string>>(json ?? "{}"); }
            catch { map = new Dictionary<string, string>(); }
            foreach (var row in GetMappingRows())
            {
                var target = map.FirstOrDefault(x => string.Equals(x.Value, row.SourceKey, StringComparison.OrdinalIgnoreCase)).Key;
                if (!string.IsNullOrWhiteSpace(target) && row.Target.Items.FindByValue(target) != null) row.Target.SelectedValue = target;
            }
        }

        /// <summary>
        /// Copies the same profile field list into each mapping dropdown.
        /// New ListItem instances are created because ASP.NET WebForms controls cannot share item instances safely across controls.
        /// </summary>
        private static void BindProfileDropDown(DropDownList ddl, IList<ListItem> sourceItems)
        {
            ddl.Items.Clear();
            foreach (var item in sourceItems) ddl.Items.Add(new ListItem(item.Text, item.Value));
        }

        /// <summary>
        /// Encodes checked role names as a semicolon-delimited value for portal settings storage.
        /// </summary>
        private static string SelectedValues(CheckBoxList list)
        {
            return string.Join(";", list.Items.Cast<ListItem>().Where(i => i.Selected).Select(i => i.Value));
        }

        /// <summary>
        /// Restores semicolon- or comma-delimited role names into a CheckBoxList.
        /// Both delimiters are accepted for backward compatibility with earlier manual settings values.
        /// </summary>
        private static void SelectValues(CheckBoxList list, string values)
        {
            var selected = new HashSet<string>((values ?? string.Empty).Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries).Select(v => v.Trim()), StringComparer.OrdinalIgnoreCase);
            foreach (ListItem item in list.Items) item.Selected = selected.Contains(item.Value);
        }

        /// <summary>
        /// Reads localized resource text and falls back to the key to keep the admin UI usable when a resource entry is missing.
        /// </summary>
        private string L(string key)
        {
            var value = Localization.GetString(key, LocalResourceFile);
            return string.IsNullOrWhiteSpace(value) ? key : value;
        }
    }
}
