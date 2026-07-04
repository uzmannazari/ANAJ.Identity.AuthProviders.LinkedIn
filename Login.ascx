<%@ Control Language="C#" AutoEventWireup="true" CodeBehind="Login.ascx.cs" Inherits="ANAJ.Identity.AuthProviders.LinkedIn.Login" %>
<asp:Panel ID="pnlLinkedIn" runat="server" CssClass="anaj-linkedin-auth">
    <asp:Literal ID="litMessage" runat="server" />
    <asp:LinkButton ID="loginButton" runat="server" CssClass="dnnPrimaryAction anaj-linkedin-login">
        Sign in with LinkedIn
    </asp:LinkButton>
</asp:Panel>
