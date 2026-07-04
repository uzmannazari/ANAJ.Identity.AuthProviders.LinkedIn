using System;
using DotNetNuke.Services.Exceptions;

namespace ANAJ.Identity.AuthProviders.LinkedIn.Components
{
    /// <summary>
    /// Centralizes optional diagnostics for the LinkedIn provider so normal sign-in traffic does not flood the DNN event log.
    /// </summary>
    internal static class LinkedInDiagnostics
    {
        /// <summary>
        /// Logs a non-critical exception only when the provider debug option is enabled for the current portal.
        /// This is used for recoverable operations, such as optional profile image synchronization or settings UI list binding.
        /// </summary>
        public static void LogDebugException(int portalId, Exception exception)
        {
            if (exception == null)
            {
                return;
            }

            try
            {
                var settings = LinkedInSettings.Load(portalId);
                if (settings != null && settings.EnableDebugLog)
                {
                    Exceptions.LogException(exception);
                }
            }
            catch
            {
                // Never let diagnostic logging create a second visible failure.
            }
        }

        /// <summary>
        /// Logs a non-critical exception only when the caller already has the loaded settings instance.
        /// This avoids a second settings lookup during the authentication callback and profile sync path.
        /// </summary>
        public static void LogDebugException(LinkedInSettings settings, Exception exception)
        {
            if (exception == null || settings == null || !settings.EnableDebugLog)
            {
                return;
            }

            try
            {
                Exceptions.LogException(exception);
            }
            catch
            {
                // Never let diagnostic logging create a second visible failure.
            }
        }
    }
}
