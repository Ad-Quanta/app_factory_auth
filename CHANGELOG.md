## 0.1.0

* Initial release of the UI-free `app_factory_auth` foundation package:
  * `AppAuthConfig`, `AuthIdentity`, `AuthOutcome`, `AuthSessionEvent`, `AuthFailure`, `AuthFailureKind`, `DeleteAccountResult`, and `PendingEmailVerification` (zero plaintext password storage).
  * `AuthGateway`, `SocialAuthClient`, and `AccountDeletionGateway` contracts.
  * `AuthOperationQueue` pure concurrency primitive (`_tail` serial queue + `_signOutEpoch` generational lock).
  * `SupabaseTimeoutHttpClient` (15s connect + stream timeout), `SupabaseGuestBootstrap` (single-flight anonymous session), and `SupabaseAuthGateway`.
  * `NativeGoogleSignInClient` (`google_sign_in ^7.2.0` with precise `aud` diagnostics and 4s sign-out timeout) and `NativeAppleSignInClient` (iOS native RawNonce + external browser OAuth preserving pre-existing guest sessions with 2s foreground return grace).
  * `SupabaseAccountDeletionClient` with 401 force-refresh retry, full `5xx` (500/502/503/504) & timeout delayed reconciliation, and `getUser()` existence probing.
  * Pure utilities: `suggestEmails`, `suggestTopEmail`, `evaluatePasswordIssues`, `isPasswordStrong`, and `matchEmailLinkFailure`.
  * Test fakes: `FakeAuthGateway`, `FakeSocialAuthClient`, and `FakeAccountDeletionGateway`.
