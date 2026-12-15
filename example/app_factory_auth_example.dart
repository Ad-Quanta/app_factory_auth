import 'dart:async';

import 'package:app_factory_auth/app_factory_auth.dart';
import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:http/http.dart' as http;
import 'package:supabase_flutter/supabase_flutter.dart';

/// Host-app wiring example showing how to construct [SupabaseAuthGateway] and
/// [SupabaseAccountDeletionClient] after `Supabase.initialize(...)` completes.
({AuthGateway authGateway, AccountDeletionGateway deletionGateway})
buildLiveAuthStack({
  required SupabaseClient supabaseClient,
  required AppLogger logger,
}) {
  const config = AppAuthConfig(
    googleWebClientId: 'your-web-client-id.apps.googleusercontent.com',
    googleIosClientId: 'your-ios-client-id.apps.googleusercontent.com',
    browserOAuthRedirectUri: 'myapp://login-callback',
    emailRedirectUri: 'myapp://login-callback',
    signOutScope: AuthSignOutScope.global,
  );

  final authGateway = SupabaseAuthGateway(
    supabaseClient: supabaseClient,
    config: config,
    logger: logger,
  );

  final deletionGateway = SupabaseAccountDeletionClient(
    supabaseClient: supabaseClient,
    tokenProvider: authGateway.refreshAndGetAccessToken,
    functionName: 'delete-account',
    logger: logger,
  );

  return (authGateway: authGateway, deletionGateway: deletionGateway);
}

/// Example demonstrating [SupabaseTimeoutHttpClient] wrapping for
/// `Supabase.initialize(...)` without executing network requests.
http.Client buildSupabaseTimeoutClient() {
  return SupabaseTimeoutHttpClient(
    http.Client(),
    timeout: const Duration(seconds: 15),
  );
}

Future<void> main() async {
  final logger = ConsoleAppLogger(
    minLevel: AppLogLevel.info,
    enableConsoleOutput: true,
  );

  // 1. Validate pure email & password utilities before network calls.
  final emailSuggestions = suggestEmails('alex@gm');
  final topSuggestion = suggestTopEmail('alex@');
  final passwordIssues = evaluatePasswordIssues('weak');
  final strongPassword = isPasswordStrong('StrongPass1!');
  final linkFailure = matchEmailLinkFailure('otp_expired');
  logger.info(
    'example.utils',
    'suggestions=$emailSuggestions top=$topSuggestion '
        'issues=${passwordIssues.length} strong=$strongPassword '
        'linkFailure=${linkFailure?.code}',
  );

  // 2. Wire in-memory fakes + AuthOperationQueue to exercise full flows offline.
  final authGateway = FakeAuthGateway();
  final deletionGateway = FakeAccountDeletionGateway(
    nextResult: const DeleteAccountResult.deleted(),
  );
  final queue = AuthOperationQueue(
    logger: logger,
    onBusyChanged: (isBusy) =>
        logger.debug('example.queue', 'queue busy=$isBusy'),
  );

  final subscription = authGateway.sessionEvents.listen((event) {
    switch (event) {
      case AuthGuestReady(:final guest):
        logger.info('example.session', 'guest ready id=${guest.userId}');
      case AuthSessionSignedIn(:final identity, :final guestAccessToken):
        // Never persist or print raw guestAccessToken; use it once to claim
        // guest data on your backend, then let it go out of scope.
        final hasGuestClaim =
            guestAccessToken != null && guestAccessToken.isNotEmpty;
        logger.info(
          'example.session',
          'signed in id=${identity.userId} hasGuestClaim=$hasGuestClaim',
        );
      case AuthSessionRestored(:final identity):
        logger.info('example.session', 'restored id=${identity.userId}');
      case AuthAccountSwitched(:final previous, :final next):
        logger.info(
          'example.session',
          'switched ${previous.userId} -> ${next.userId}',
        );
      case AuthPasswordRecovery(:final identity):
        logger.info(
          'example.session',
          'recovery pending id=${identity.userId}',
        );
      case AuthSessionSignedOut(:final previousUserId):
        logger.info(
          'example.session',
          'signed out previousUserId=${previousUserId ?? '-'}',
        );
    }
  });

  try {
    // 3. Single-flight anonymous guest session bootstrap.
    final guest = await authGateway.ensureGuestSession();
    logger.info('example.auth', 'guest=${guest?.userId}');

    // 4. Serialized unified email/password entry guarded by generational epoch.
    final authOutcome = await queue.enqueueIfCurrent<AuthOutcome>(
      'continue_email_password',
      (isStillCurrent) async {
        final outcome = await authGateway.continueWithEmailPassword(
          email: 'alex@example.com',
          password: 'StrongPass1!',
        );
        return isStillCurrent() ? outcome : null;
      },
    );

    if (authOutcome != null) {
      switch (authOutcome) {
        case AuthAuthenticated(:final identity):
          logger.info('example.auth', 'authenticated user=${identity.userId}');
        case AuthEmailVerificationRequired(:final email, :final pending):
          logger.info(
            'example.auth',
            'otp required for $email remaining=${pending?.remaining().inMinutes}m',
          );
          await authGateway.verifyEmailOtp(
            email: email,
            token: '123456',
            kind: EmailOtpKind.signup,
          );
        case AuthCancelled():
          logger.info('example.auth', 'user cancelled sign-in');
        case AuthFailedOutcome(:final failure):
          // Map failure.kind / failure.code to localized UI text in the app.
          logger.warn(
            'example.auth',
            'auth failed kind=${failure.kind.name} code=${failure.code}',
          );
      }
    }

    // 5. Refresh token safely before backend requests.
    final token = await authGateway.refreshAndGetAccessToken();
    logger.info('example.token', 'token available=${token != null}');

    // 6. Account deletion followed by local-only signOut(revokeRemote: false).
    final deleteResult = await deletionGateway.deleteAccount();
    if (deleteResult.isSuccess) {
      queue.advanceSignOutEpoch();
      await authGateway.signOut(revokeRemote: false);
    }
  } finally {
    await subscription.cancel();
    await authGateway.dispose();
  }
}
