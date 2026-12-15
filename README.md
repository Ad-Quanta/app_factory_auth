# app_factory_auth

UI-free authentication foundation for App Factory Flutter applications.

`app_factory_auth` isolates Supabase Auth, Google Sign-In (`^7.2.0`), Sign in
with Apple (`>=7.0.1 <9.0.0`), HTTP header/stream timeouts, single-flight
anonymous guest bootstrapping, concurrency serialization, generational sign-out
locking, and weak-network account deletion reconciliation behind pure SDK-free
contracts.

It contains **zero Flutter UI widgets**, **zero `app_factory_firebase`
dependencies**, and logs exclusively through `app_factory_logging`.

## Overview & What This Package Does Not Own

`app_factory_auth` provides the domain contracts, concurrency primitive,
Supabase/social adapters, pure validation utilities, and in-memory test fakes
for authentication. The host application remains responsible for:

- Calling `Supabase.initialize(...)` (optionally passing
  `SupabaseTimeoutHttpClient`) and injecting the resulting `SupabaseClient`
- Managing Supabase Dashboard auth providers, deep-link schemes, email templates
  (including OTP `{{ .Token }}`), and `delete-account` Edge Function deployment
- Native Google & Apple developer portal and platform setup (OAuth client IDs,
  URL schemes / `AndroidManifest.xml` / `Info.plist`, `Sign in with Apple`
  entitlements, Service IDs)
- Riverpod / state-management wiring (e.g., an app `AuthController` or
  `SessionCoordinator`)
- All Flutter UI screens, navigation, and localized copy mapped from
  `AuthFailure.kind` / `AuthFailure.code`
- Backend guest-asset claiming when upgrading an anonymous guest session to a
  formal account

## Installation

### From Git tag (current internal distribution)

```yaml
dependencies:
  app_factory_auth:
    git:
      url: https://github.com/Ad-Quanta/app_factory_auth.git
      ref: v0.1.0
```

### Standard hosted / versioned dependency

```yaml
dependencies:
  app_factory_auth: ^0.1.0
```

Then run:

```bash
flutter pub get
```

## Quick Start / Bootstrap

The host application owns `Supabase.initialize(...)` and constructs
`SupabaseAuthGateway` and `SupabaseAccountDeletionClient` once Supabase is
ready:

```dart
import 'package:app_factory_auth/app_factory_auth.dart';
import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:http/http.dart' as http;
import 'package:supabase_flutter/supabase_flutter.dart';

Future<({AuthGateway authGateway, AccountDeletionGateway deletionGateway})>
bootstrapAuth({
  required String supabaseUrl,
  required String supabasePublishableKey,
  required String googleWebClientId,
  required String googleIosClientId,
  required AppLogger logger,
}) async {
  // Wrap the HTTP client so stalled response body streams also time out (15s default).
  await Supabase.initialize(
    url: supabaseUrl,
    publishableKey: supabasePublishableKey,
    httpClient: SupabaseTimeoutHttpClient(
      http.Client(),
      timeout: const Duration(seconds: 15),
    ),
  );

  final supabase = Supabase.instance.client;

  final authGateway = SupabaseAuthGateway(
    supabaseClient: supabase,
    config: AppAuthConfig(
      googleWebClientId: googleWebClientId,
      googleIosClientId: googleIosClientId,
      browserOAuthRedirectUri: 'myapp://login-callback',
      emailRedirectUri: 'myapp://login-callback',
      enableGuestSession: true,
      requireEmailVerification: true,
      signOutScope: AuthSignOutScope.global,
    ),
    logger: logger,
  );

  final deletionGateway = SupabaseAccountDeletionClient(
    supabaseClient: supabase,
    tokenProvider: authGateway.refreshAndGetAccessToken,
    functionName: 'delete-account',
    logger: logger,
  );

  return (authGateway: authGateway, deletionGateway: deletionGateway);
}
```

`SupabaseTimeoutHttpClient` applies its `timeout` (default `15s`) both to
receiving initial response headers (`send`) and to reading the response byte
stream (`response.stream.timeout(timeout)`).

## Core Flows

### 1. Email & Password, OTP Verification, and Password Recovery

#### Unified sign-in / sign-up (`continueWithEmailPassword`)

`continueWithEmailPassword` first attempts `signInWithPassword`. Only when
sign-in returns `AuthFailureKind.invalidCredentials` does it fall back to
`signUpWithPassword`:

- When Supabase rejects signup for an already-registered email using an
  obfuscated placeholder `User` with `identities.isEmpty`, `signUpWithPassword`
  returns `AuthFailureKind.accountExists` (`code: 'ACCOUNT_EXISTS'`).
- `continueWithEmailPassword` catches that `accountExists` result and translates
  it back to `AuthFailureKind.invalidCredentials` (`code: 'INVALID_CREDENTIALS'`)
  because the account already exists and the entered password was wrong.

```dart
final outcome = await authGateway.continueWithEmailPassword(
  email: email,
  password: password,
);

switch (outcome) {
  case AuthAuthenticated(:final identity):
    // Verified formal session established; sessionEvents also emits signedIn.
    break;
  case AuthEmailVerificationRequired(:final email, :final pending):
    // Navigate to OTP entry screen; note PendingEmailVerification holds NO password.
    final remaining = pending?.remaining() ?? const Duration(minutes: 30);
    break;
  case AuthCancelled():
    break;
  case AuthFailedOutcome(:final failure):
    // Map failure.kind / failure.code to localized UI copy.
    break;
}
```

#### Email OTP verification & resending

`PendingEmailVerification` tracks only `email` and `expiresAt` (default 30
minutes via `PendingEmailVerification.forTtl`) and intentionally stores **zero
plaintext passwords**.

```dart
// Verify signup OTP
final verifyOutcome = await authGateway.verifyEmailOtp(
  email: email,
  token: otpCode,
  kind: EmailOtpKind.signup,
);

// Resend signup verification OTP / email
await authGateway.resendVerificationEmail(email: email);
```

Supported `EmailOtpKind` values:

- `EmailOtpKind.signup`
- `EmailOtpKind.recovery`
- `EmailOtpKind.emailChange`

#### Forgot password & recovery session hold (`_holdingRecovery`)

When resetting a password:

1. Call `sendPasswordResetEmail(email: email)` to dispatch the reset OTP/link.
2. Verify the recovery OTP with
   `verifyEmailOtp(email: email, token: otp, kind: EmailOtpKind.recovery)` (or
   handle a deep-link `AuthChangeEvent.passwordRecovery`).
3. While recovery is in progress, `SupabaseAuthGateway` sets `_holdingRecovery = true`:
   - `currentFormalUser` returns `null` so the app does not treat the temporary
     recovery session as a normal logged-in session.
   - `sessionEvents` emits `AuthSessionEvent.passwordRecovery(identity)` instead
     of `AuthSessionSignedIn`.
4. Call `updatePassword(newPassword: newPassword)`:
   - If `updatePassword` succeeds, `_holdingRecovery` clears and the verified
     user is promoted to `currentFormalUser` with `AuthSessionSignedIn`.
   - If `updatePassword` fails (e.g., `AuthFailureKind.weakPassword` or network
     error), `_holdingRecovery` remains `true` so the user can fix the password
     and retry `updatePassword`.
   - **If the user abandons password recovery** (e.g., presses back or closes
     the reset screen before finishing `updatePassword`), the host app **must**
     call `await authGateway.signOut()` so `_holdingRecovery` resets and the
     temporary recovery session is cleared.

```dart
await authGateway.sendPasswordResetEmail(email: email);

final otpOutcome = await authGateway.verifyEmailOtp(
  email: email,
  token: recoveryOtp,
  kind: EmailOtpKind.recovery,
);
if (otpOutcome is AuthAuthenticated) {
  try {
    await authGateway.updatePassword(newPassword: newPassword);
  } on AuthFailure catch (failure) {
    // Retryable while recovery session is held, OR abandon explicitly:
    if (userAbandonedRecovery) {
      await authGateway.signOut();
    }
  }
}
```

### 2. Google & Apple Sign-In

`SupabaseAuthGateway` wires `NativeGoogleSignInClient` and
`NativeAppleSignInClient` automatically by default (or accepts custom
`SocialAuthClient` implementations).

#### Google Sign-In (`NativeGoogleSignInClient`)

Built on `google_sign_in ^7.2.0`:

- Lazily initializes `GoogleSignIn.instance.initialize` once (and clears cached
  init state on failure so a transient error can retry).
- Awaits any in-flight native `signOut()` bounded by
  `AppAuthConfig.googleSignOutTimeout` (default `4s`) before starting a new
  `authenticate()`.
- Exchanges the Google ID token with Supabase under
  `AppAuthConfig.googleTokenExchangeTimeout` (default `30s`).
- Inspects unverified JWT `aud` claims on HTTP 400 rejections so client/audience
  misconfiguration reports `GOOGLE_AUDIENCE_MISMATCH`
  (`AuthFailureKind.configuration`) or `GOOGLE_PROVIDER_DISABLED`, rather than
  treating every 400 error as an audience mismatch.

```dart
final googleOutcome = await authGateway.signInWithGoogle();
```

#### Apple Sign-In (`NativeAppleSignInClient`)

- **On native iOS** (`!kIsWeb && defaultTargetPlatform == TargetPlatform.iOS`):
  generates a cryptographic raw nonce, passes its SHA-256 hash to
  `SignInWithApple.getAppleIDCredential`, exchanges `idToken` + `rawNonce` with
  Supabase, and best-effort persists Apple's one-time `givenName`/`familyName`
  to user metadata (`full_name`, `name`).
- **On non-iOS platforms** (Android, Web, macOS, etc.): launches external
  browser OAuth (`LaunchMode.externalApplication`) with
  `AppAuthConfig.browserOAuthRedirectUri`:
  - **Preserves existing guest sessions**: `NativeAppleSignInClient`
    deliberately does **not** sign out an active anonymous guest session before
    opening the external browser, so cancelling OAuth never discards guest data.
  - Uses a lifecycle observer waiting up to
    `AppAuthConfig.browserOAuthTimeout` (default `5m`). After the app leaves
    and returns to foreground (`resumed`), it waits
    `AppAuthConfig.browserReturnGrace` (default `2s`) for a deep-link session
    before resolving to `AuthOutcome.cancelled()`.

```dart
final appleOutcome = await authGateway.signInWithApple();
```

### 3. Anonymous Guest Bootstrap & Guest-to-Formal Claim

`SupabaseGuestBootstrap` provides single-flight anonymous bootstrapping:

- Concurrent callers share one in-flight `signInAnonymously()` call.
- Non-anonymous users (including unverified email users) are **never** wrapped
  as guests (`ensureGuestSession()` returns `null`).
- `SupabaseAuthGateway.ensureGuestSession()` respects
  `AppAuthConfig.enableGuestSession` and emits `AuthSessionEvent.guestReady`
  when a new anonymous session is created.

When an anonymous guest signs in to a formal account (`signInWithPassword`,
`signUpWithPassword`, non-recovery `verifyEmailOtp`, `signInWithGoogle`, or
`signInWithApple`), `SupabaseAuthGateway` captures the active guest JWT before
switching sessions and delivers it once on `AuthSessionSignedIn.guestAccessToken`:

```dart
final guest = await authGateway.ensureGuestSession();

final sub = authGateway.sessionEvents.listen((event) async {
  switch (event) {
    case AuthSessionSignedIn(:final identity, :final guestAccessToken):
      if (guestAccessToken != null) {
        // Claim anonymous guest data/balance on backend once, then drop the token.
        await backendClient.claimGuestAccount(
          targetUserId: identity.userId,
          guestJwt: guestAccessToken,
        );
      }
    case AuthSessionRestored(:final identity):
    case AuthAccountSwitched(:final previous, :final next):
    case AuthSessionSignedOut(:final previousUserId):
    case AuthGuestReady(:final guest):
    case AuthPasswordRecovery(:final identity):
      break;
  }
});
```

> [!CAUTION]
> Treat `AuthSessionSignedIn.guestAccessToken` as a one-time, ephemeral
> credential. Send it directly to your backend claim endpoint and discard it
> immediately. **Never** persist it to local storage or log the raw JWT.

### 4. Concurrency Serialization & Sign-Out Generational Lock (`AuthOperationQueue`)

`AuthOperationQueue` provides a serial `_tail` queue plus a synchronous
`_signOutEpoch` counter for an application's `AuthController`:

- `enqueue` serializes interactive auth operations (`restore`, `signIn`,
  `refresh`) without poisoning subsequent queued tasks when an earlier operation
  throws.
- `advanceSignOutEpoch()` increments `_signOutEpoch` **immediately** without
  waiting behind a slow or blocked network operation on `_tail`.
- `enqueueIfCurrent` skips queued operations (returning `null`) if sign-out
  advanced the epoch while they were waiting, and passes `isStillCurrent()` so
  in-flight work can abort before committing stale state.

```dart
final queue = AuthOperationQueue(
  logger: logger,
  onBusyChanged: (isBusy) => notifyUiBusy(isBusy),
);

Future<AuthOutcome?> signInSerialized(String email, String password) {
  return queue.enqueueIfCurrent<AuthOutcome>('sign_in_password', (
    isStillCurrent,
  ) async {
    final outcome = await authGateway.continueWithEmailPassword(
      email: email,
      password: password,
    );
    if (!isStillCurrent()) return null;
    return outcome;
  });
}

Future<void> signOutNow() async {
  // Invalidates queued/in-flight auth state commits immediately.
  queue.advanceSignOutEpoch();
  await authGateway.signOut();
}
```

### 5. Access Token Refresh & Invalid Session Cleanup

`refreshAndGetAccessToken({bool forceRefresh = false})`:

- Returns the cached token immediately when `!forceRefresh` and remaining token
  lifetime exceeds `AppAuthConfig.tokenRefreshLeeway` (default `2m`).
- Deduplicates concurrent refreshes into a single in-flight RPC.
- On permanent session invalidation (`isPermanentSessionInvalidError`: e.g.,
  `refresh_token_not_found`, `refresh_token_already_used`, `session_expired`,
  `user_not_found`, `user_banned`, or HTTP 401/403), clears local session state
  (`SignOutScope.local`) and returns `null`.
- On transient errors:
  - Returns `null` when `forceRefresh == true`.
  - **Never** silently returns an already-expired cached token (returns `null`).
  - Returns the cached token only when `!forceRefresh` and the cached token is
    still unexpired.

```dart
final accessToken = await authGateway.refreshAndGetAccessToken();
if (accessToken == null) {
  // Require re-authentication or trigger guest fallback depending on app flow.
}
```

### 6. Local-First Non-Blocking `signOut`

`SupabaseAuthGateway.signOut({bool revokeRemote = true})`:

1. Clears local recovery/guest/formal state (`_holdingRecovery`,
   `_lastGuestAccessToken`, `_lastGuestUserId`, `_lastFormalUser`) immediately.
2. Emits `AuthSessionEvent.signedOut` synchronously so UI and downstream
   coordinators transition without waiting on slow networks.
3. Dispatches remote Supabase `signOut(scope: ...)` (bounded by
   `remoteSignOutTimeout`, default `4s`) and, for Google users, native
   `googleClient.signOut()` (bounded by `googleSignOutTimeout`, default `4s`) as
   unawaited best-effort background tasks.

Remote scope selection:

- `revokeRemote: true` and `config.signOutScope == AuthSignOutScope.global` ->
  `SignOutScope.global`
- Otherwise (including `revokeRemote: false`) -> `SignOutScope.local`

### 7. Weak-Network Account Deletion Reconciliation (`SupabaseAccountDeletionClient`)

`SupabaseAccountDeletionClient` invokes your backend `delete-account` Edge
Function (HTTP status mapped via `mapDeleteAccountHttpStatus`) with resilient
weak-network reconciliation:

1. Reads an access token via `tokenProvider(forceRefresh: false)`. If missing,
   probes `supabaseClient.auth.getUser()`; if gone, returns
   `DeleteAccountResult.alreadyDeleted()`.
2. Calls `supabaseClient.functions.invoke(functionName, ...)` under
   `deleteTimeout` (default `15s`).
3. **On HTTP `401`**: calls `tokenProvider(forceRefresh: true)` once and retries;
   if refresh returns `null`, probes `getUser()` and returns `alreadyDeleted` if
   the account no longer exists.
4. **On `5xx` (`500`/`502`/`503`/`504`), timeout, or network error**: waits
   `reconcileDelay` (default `1s`), retries once with `reconcileTimeout`
   (default `10s`) (treating retry `2xx` as `alreadyDeleted`), and if still
   inconclusive probes `getUser()`.
5. When `result.isSuccess` (`DeleteAccountStatus.deleted` or
   `DeleteAccountStatus.alreadyDeleted`), **clean up local state with
   `revokeRemote: false`**:

```dart
final deleteResult = await deletionGateway.deleteAccount();
if (deleteResult.isSuccess) {
  await authGateway.signOut(revokeRemote: false);
} else {
  // Surface localized retry error using deleteResult.failureKind / errorCode.
}
```

### 8. Pure Utilities

- **Email typo/domain autocomplete (`email_suggestions.dart`)**:
  - `suggestEmails(input, {domains = defaultEmailDomainSuggestions, maxSuggestions = 3})`
  - `suggestTopEmail(input, {domains = defaultEmailDomainSuggestions})`
  - Suggests only when `@` follows a non-empty local part and the domain fragment
    does not yet contain `.`.
- **Password strength policy (`password_policy.dart`)**:
  - `evaluatePasswordIssues(password, {minLength = defaultPasswordMinimumLength})`
    -> returns `List<PasswordIssue>` (`tooShort`, `missingUppercase`,
    `missingLowercase`, `missingDigit`, `missingSpecial`) without trimming
    leading/trailing spaces.
  - `isPasswordStrong(password, {minLength = defaultPasswordMinimumLength})`
- **Email deep-link / PKCE failure matcher (`email_link_failure.dart`)**:
  - `matchEmailLinkFailure(error)` -> identifies `otp_expired`
    (`AuthFailureKind.emailLinkExpired`) and `bad_code_verifier`
    (`AuthFailureKind.emailLinkMismatch`).

```dart
final suggestions = suggestEmails('alice@gm'); // ['alice@gmail.com', 'alice@gmx.com', 'alice@gmx.net']
final issues = evaluatePasswordIssues('weak'); // [tooShort, missingUppercase, missingDigit, missingSpecial]
final strong = isPasswordStrong('StrongPass1!'); // true
final linkFailure = matchEmailLinkFailure('otp_expired'); // AuthFailureKind.emailLinkExpired
```

## Testing with Fakes

`app_factory_auth` ships programmable in-memory fakes for unit and widget tests:

- `FakeAuthGateway`
- `FakeSocialAuthClient`
- `FakeAccountDeletionGateway`

```dart
import 'package:app_factory_auth/app_factory_auth.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('guest upgrade emits guestAccessToken and delete uses local signOut', () async {
    final auth = FakeAuthGateway();
    addTearDown(auth.dispose);

    final deletion = FakeAccountDeletionGateway(
      nextResult: const DeleteAccountResult.alreadyDeleted(),
    );
    final social = FakeSocialAuthClient(provider: SocialAuthProvider.apple);

    final events = <AuthSessionEvent>[];
    final sub = auth.sessionEvents.listen(events.add);
    addTearDown(sub.cancel);

    await auth.ensureGuestSession();
    final outcome = await auth.signInWithGoogle();
    expect(outcome, isA<AuthAuthenticated>());
    expect(await social.isSupported(), isTrue);

    final deleteRes = await deletion.deleteAccount();
    expect(deleteRes.isSuccess, isTrue);
    await auth.signOut(revokeRemote: false);
    expect(auth.signOutRevokeRemoteHistory, <bool>[false]);

    await Future<void>.delayed(Duration.zero);
    final signedIn = events.whereType<AuthSessionSignedIn>().single;
    expect(signedIn.guestAccessToken, 'fake-guest-token');
  });
}
```

See [example/app_factory_auth_example.dart](example/app_factory_auth_example.dart)
for a runnable end-to-end sample.

## Known Boundaries & Pitfalls

1. **Local-first `signOut` vs background revocation timing**:
   `SupabaseAuthGateway.signOut` clears local state and emits
   `AuthSessionSignedOut` immediately without awaiting `remoteSignOutTimeout`
   or `googleSignOutTimeout`. Remote session revocation and Google account cache
   clearing run best-effort in the background (`NativeGoogleSignInClient.signIn`
   still awaits any in-flight `_pendingSignOut` before re-authenticating).
2. **Abandoning password recovery requires `signOut()`**:
   Once `verifyEmailOtp(..., kind: EmailOtpKind.recovery)` or
   `AuthChangeEvent.passwordRecovery` activates `_holdingRecovery`,
   `currentFormalUser` returns `null` until `updatePassword` succeeds. If the
   user cancels out of the password reset UI, you **must** call
   `authGateway.signOut()` so the recovery lock and session do not linger.
3. **`guestAccessToken` handling**:
   `AuthSessionSignedIn.guestAccessToken` is an active anonymous JWT captured
   just before formal sign-in. Pass it directly to your backend claim endpoint
   and let it fall out of scope; never store it in preferences/databases or
   write raw JWT strings to logs.
4. **Never display `AuthFailure.message` directly in end-user UI**:
   `AuthFailure.message` is an unlocalized English diagnostic string. Always
   switch on `AuthFailure.kind` (and `AuthFailure.code` when needed) to show
   localized copy in your app's UI layer.
5. **Gateway lifecycle**:
   Call `await gateway.dispose()` when tearing down the owning container or
   test to cancel Supabase `onAuthStateChange` subscriptions and close
   `sessionEvents`.

## Out of Scope

- Flutter auth screens, forms, buttons, or dialogs
- Riverpod providers or application router guards
- `Supabase.initialize(...)` execution or Supabase project/backend setup
- Firebase dependencies (`app_factory_firebase`)

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and
[NOTICE](NOTICE).
