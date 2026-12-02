import '../models/auth_outcome.dart';

/// Supported third-party identity providers.
enum SocialAuthProvider { google, apple }

/// Abstraction over a native or browser-based social sign-in provider.
abstract interface class SocialAuthClient {
  /// Provider handled by this client.
  SocialAuthProvider get provider;

  /// Whether this provider is supported on the current platform/device.
  Future<bool> isSupported();

  /// Runs the interactive sign-in flow and exchanges credentials for a session.
  Future<AuthOutcome> signIn();

  /// Clears any cached provider credentials on sign-out.
  Future<void> signOut();
}
