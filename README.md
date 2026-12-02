# app_factory_auth

UI-free authentication foundation for App Factory Flutter applications.

`app_factory_auth` isolates Supabase Auth, Google Sign-In (`^7.2.0`), Sign in with
Apple (`>=7.0.1 <9.0.0`), HTTP stream timeouts, single-flight anonymous guest
bootstrapping, concurrency queueing, and weak-network account deletion
reconciliation behind pure SDK-free contracts.

It contains **zero Flutter UI widgets**, **zero `app_factory_firebase`
dependencies**, and logs exclusively through `app_factory_logging`.

## Setup

The host application owns `Supabase.initialize(...)` and injects the
initialized `SupabaseClient`:

```dart
await Supabase.initialize(
  url: supabaseUrl,
  publishableKey: supabasePublishableKey,
  httpClient: SupabaseTimeoutHttpClient(http.Client()),
);

final authGateway = SupabaseAuthGateway(
  supabaseClient: Supabase.instance.client,
  config: const AppAuthConfig(
    googleWebClientId: googleWebClientId,
    googleIosClientId: googleIosClientId,
    browserOAuthRedirectUri: 'myapp://login-callback',
    signOutScope: AuthSignOutScope.global,
  ),
  logger: logger,
);
```

## Components

- **Contracts & Models**: `AppAuthConfig`, `AuthIdentity`, `AuthOutcome`,
  `AuthSessionEvent`, `AuthFailure`, `AuthFailureKind`, `AuthGateway`,
  `SocialAuthClient`, `AccountDeletionGateway`, `DeleteAccountResult`,
  `PendingEmailVerification` (no plaintext password storage).
- **Concurrency Primitive**: `AuthOperationQueue` (`_tail` serial queue +
  `_signOutEpoch` generational lock).
- **Supabase & Native Clients**: `SupabaseTimeoutHttpClient`,
  `SupabaseGuestBootstrap`, `SupabaseAuthGateway`, `NativeGoogleSignInClient`,
  `NativeAppleSignInClient`, `SupabaseAccountDeletionClient`.
- **Pure Utilities**: `suggestEmails`, `suggestTopEmail`,
  `evaluatePasswordIssues`, `isPasswordStrong`, `matchEmailLinkFailure`.
- **Test Fakes**: `FakeAuthGateway`, `FakeSocialAuthClient`,
  `FakeAccountDeletionGateway`.
