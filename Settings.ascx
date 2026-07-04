<%@ Control Language="C#" AutoEventWireup="true" CodeBehind="Settings.ascx.cs" Inherits="ANAJ.Identity.AuthProviders.LinkedIn.Settings" %>
<%@ Register TagPrefix="dnn" Namespace="DotNetNuke.UI.WebControls" Assembly="DotNetNuke" %>
<%@ Register TagPrefix="dnn" TagName="Label" Src="~/controls/LabelControl.ascx" %>

<dnn:PropertyEditorControl ID="SettingsEditor" runat="server" helpstyle-cssclass="dnnFormHelpContent dnnClear" labelstyle-cssclass="SubHead" editmode="Edit" SortMode="SortOrderAttribute" />

<div class="dnnForm anaj-linkedin-settings">
    <asp:Literal ID="litResult" runat="server" />
    <h2 class="dnnFormSectionHead"><a href="#">LinkedIn OAuth / OIDC Settings</a></h2>
    <fieldset>
        <div class="dnnFormItem"><dnn:Label ID="lblAuthorizationEndpoint" runat="server" ControlName="txtAuthorizationEndpoint" ResourceKey="AuthorizationEndpoint" /><asp:TextBox ID="txtAuthorizationEndpoint" runat="server" CssClass="dnnFormInput" Width="520" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblTokenEndpoint" runat="server" ControlName="txtTokenEndpoint" ResourceKey="TokenEndpoint" /><asp:TextBox ID="txtTokenEndpoint" runat="server" CssClass="dnnFormInput" Width="520" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblUserInfoEndpoint" runat="server" ControlName="txtUserInfoEndpoint" ResourceKey="UserInfoEndpoint" /><asp:TextBox ID="txtUserInfoEndpoint" runat="server" CssClass="dnnFormInput" Width="520" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblScope" runat="server" ControlName="txtScope" ResourceKey="Scope" /><asp:TextBox ID="txtScope" runat="server" CssClass="dnnFormInput" Width="360" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblCallbackUrl" runat="server" ControlName="txtCallbackUrl" ResourceKey="CallbackUrl" /><asp:TextBox ID="txtCallbackUrl" runat="server" CssClass="dnnFormInput" Width="520" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblUsernameMode" runat="server" ControlName="ddlUsernameMode" ResourceKey="UsernameMode" /><asp:DropDownList ID="ddlUsernameMode" runat="server"><asp:ListItem Value="Email">Email</asp:ListItem><asp:ListItem Value="LinkedInId">LinkedInId</asp:ListItem></asp:DropDownList></div>
        <div class="dnnFormItem"><dnn:Label ID="lblAutoCreateUser" runat="server" ControlName="chkAutoCreateUser" ResourceKey="AutoCreateUser" /><asp:CheckBox ID="chkAutoCreateUser" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblAutoLinkByEmail" runat="server" ControlName="chkAutoLinkByEmail" ResourceKey="AutoLinkByEmail" /><asp:CheckBox ID="chkAutoLinkByEmail" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblRequireVerifiedEmailForAutoLink" runat="server" ControlName="chkRequireVerifiedEmailForAutoLink" ResourceKey="RequireVerifiedEmailForAutoLink" /><asp:CheckBox ID="chkRequireVerifiedEmailForAutoLink" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblSyncProfileOnLogin" runat="server" ControlName="chkSyncProfileOnLogin" ResourceKey="SyncProfileOnLogin" /><asp:CheckBox ID="chkSyncProfileOnLogin" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblDefaultRoleName" runat="server" ControlName="chkDefaultRoles" ResourceKey="DefaultRoleName" /><asp:CheckBoxList ID="chkDefaultRoles" runat="server" RepeatColumns="2" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblMapLinkedInId" runat="server" ControlName="ddlMapLinkedInId" ResourceKey="MapLinkedInId" /><asp:DropDownList ID="ddlMapLinkedInId" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblMapFirstName" runat="server" ControlName="ddlMapFirstName" ResourceKey="MapFirstName" /><asp:DropDownList ID="ddlMapFirstName" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblMapLastName" runat="server" ControlName="ddlMapLastName" ResourceKey="MapLastName" /><asp:DropDownList ID="ddlMapLastName" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblMapDisplayName" runat="server" ControlName="ddlMapDisplayName" ResourceKey="MapDisplayName" /><asp:DropDownList ID="ddlMapDisplayName" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblMapEmail" runat="server" ControlName="ddlMapEmail" ResourceKey="MapEmail" /><asp:DropDownList ID="ddlMapEmail" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblMapEmailVerified" runat="server" ControlName="ddlMapEmailVerified" ResourceKey="MapEmailVerified" /><asp:DropDownList ID="ddlMapEmailVerified" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblMapLocale" runat="server" ControlName="ddlMapLocale" ResourceKey="MapLocale" /><asp:DropDownList ID="ddlMapLocale" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblMapPicture" runat="server" ControlName="ddlMapPicture" ResourceKey="MapPicture" /><asp:DropDownList ID="ddlMapPicture" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblMapPictureUrl" runat="server" ControlName="ddlMapPictureUrl" ResourceKey="MapPictureUrl" /><asp:DropDownList ID="ddlMapPictureUrl" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblMapAuthProvider" runat="server" ControlName="ddlMapAuthProvider" ResourceKey="MapAuthProvider" /><asp:DropDownList ID="ddlMapAuthProvider" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblMapExternalVerified" runat="server" ControlName="ddlMapExternalVerified" ResourceKey="MapExternalVerified" /><asp:DropDownList ID="ddlMapExternalVerified" runat="server" /></div>
        <div class="dnnFormItem"><dnn:Label ID="lblEnableDebugLog" runat="server" ControlName="chkEnableDebugLog" ResourceKey="EnableDebugLog" /><asp:CheckBox ID="chkEnableDebugLog" runat="server" /></div>
    </fieldset>
</div>
