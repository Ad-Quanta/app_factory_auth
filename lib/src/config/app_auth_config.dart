import 'package:flutter/foundation.dart';

/// Scope applied when revoking a Supabase session on sign-out.
enum AuthSignOutScope {
  /// Clears only the current local client session.
  local,

  /// Revokes all active sessions / refresh tokens across devices.
  global,
}

/// Configuration for [SupabaseAuthGateway] and native social clients.
///
/// The host application must complete `Supabase.initialize(...)` before
/// constructing the gateway and pass the resulting `SupabaseClient`. This
/// package never initializes Supabase itself.
@immutable
class AppAuthConfig {
  /// Creates an authentication configuration.
  const AppAuthConfig({
    required this.googleWebClientId,
    this.googleIosClientId = '',
    this.browserOAuthRedirectUri,
    this.emailRedirectUri,
    this.enableGuestSession = true,
    this.requireEmailVerification = true,
    this.signOutScope = AuthSignOutScope.local,
    this.tokenRefreshLeeway = const Duration(minutes: 2),
    this.remoteSignOutTimeout = const Duration(seconds: 4),
    this.googleSignOutTimeout = const Duration(seconds: 4),
    this.googleTokenExchangeTimeout = const Duration(seconds: 30),
    this.browserOAuthTimeout = const Duration(minutes: 5),
    this.browserReturnGrace = const Duration(seconds: 2),
  });

  /// OAuth Web Client ID used as `serverClientId` for Google Sign-In.
  final String googleWebClientId;

  /// Optional iOS-specific Google OAuth Client ID.
  final String googleIosClientId;

  /// Deep-link redirect URI used by external browser OAuth flows (e.g. Apple on Android).
  final String? browserOAuthRedirectUri;

  /// Optional redirect URI for signup confirmation and password-reset emails.
  final String? emailRedirectUri;

  /// Whether anonymous guest sessions are enabled when requested.
  final bool enableGuestSession;

  /// Whether email/password accounts require `emailConfirmedAt != null` before
  /// being exposed as a formal user.
  final bool requireEmailVerification;

  /// Scope used for remote sign-out when `revokeRemote` is true.
  final AuthSignOutScope signOutScope;

  /// Minimum remaining lifetime before an access token is proactively refreshed.
  final Duration tokenRefreshLeeway;

  /// Timeout applied to remote Supabase sign-out calls.
  final Duration remoteSignOutTimeout;

  /// Timeout applied to Google native `signOut()` calls.
  final Duration googleSignOutTimeout;

  /// Timeout applied when exchanging a Google ID token with Supabase.
  final Duration googleTokenExchangeTimeout;

  /// Maximum duration waited for external browser OAuth completion.
  final Duration browserOAuthTimeout;

  /// Grace period after returning to foreground before treating browser OAuth as cancelled.
  final Duration browserReturnGrace;
}
