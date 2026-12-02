import '../contracts/social_auth_client.dart';
import '../models/auth_identity.dart';
import '../models/auth_outcome.dart';

/// Programmable in-memory fake for [SocialAuthClient].
class FakeSocialAuthClient implements SocialAuthClient {
  /// Creates a [FakeSocialAuthClient].
  FakeSocialAuthClient({
    required this.provider,
    this.supported = true,
    this.nextOutcome,
    this.nextSignInError,
    this.nextSignOutError,
  });

  @override
  final SocialAuthProvider provider;

  bool supported;
  AuthOutcome? nextOutcome;
  Object? nextSignInError;
  Object? nextSignOutError;

  int signInCalls = 0;
  int signOutCalls = 0;

  @override
  Future<bool> isSupported() async => supported;

  @override
  Future<AuthOutcome> signIn() async {
    signInCalls++;
    if (nextSignInError != null) throw nextSignInError!;
    return nextOutcome ??
        AuthOutcome.authenticated(
          AuthIdentity(
            userId: '${provider.name}-user-1',
            isAnonymous: false,
            emailVerified: true,
            provider: provider.name,
            email: '${provider.name}@example.com',
          ),
        );
  }

  @override
  Future<void> signOut() async {
    signOutCalls++;
    if (nextSignOutError != null) throw nextSignOutError!;
  }
}
