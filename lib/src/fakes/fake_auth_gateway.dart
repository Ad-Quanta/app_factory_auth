import 'dart:async';

import '../contracts/auth_gateway.dart';
import '../models/auth_failure.dart';
import '../models/auth_identity.dart';
import '../models/auth_outcome.dart';
import '../models/auth_session_event.dart';
import '../models/pending_email_verification.dart';

/// Programmable in-memory fake implementation of [AuthGateway] for unit and
/// widget tests.
class FakeAuthGateway implements AuthGateway {
  /// Creates a [FakeAuthGateway].
  FakeAuthGateway({
    AuthIdentity? initialFormalUser,
    AuthIdentity? initialGuestUser,
    String? initialGuestAccessToken,
    String? initialFormalAccessToken = 'fake-access-token',
  }) : _formalUser = initialFormalUser,
       _guestUser = initialGuestUser,
       _guestAccessToken = initialGuestAccessToken,
       _formalAccessToken = initialFormalAccessToken;

  final StreamController<AuthSessionEvent> _eventsController =
      StreamController<AuthSessionEvent>.broadcast();

  AuthIdentity? _formalUser;
  AuthIdentity? _guestUser;
  String? _guestAccessToken;
  String? _formalAccessToken;

  /// Programmable outcomes and responses.
  AuthOutcome? nextPasswordSignInOutcome;
  AuthOutcome? nextSignUpOutcome;
  AuthOutcome? nextGoogleSignInOutcome;
  AuthOutcome? nextAppleSignInOutcome;
  AuthOutcome? nextVerifyOtpOutcome;
  AuthIdentity? nextGuestUser;
  String? nextGuestAccessToken;
  String? nextRefreshedAccessToken;
  Object? nextRefreshError;
  Object? nextResendError;
  Object? nextPasswordResetError;
  Object? nextUpdatePasswordError;
  Object? nextSignOutError;

  /// Recorded call counters and arguments for assertions.
  int ensureGuestSessionCalls = 0;
  int refreshAccessTokenCalls = 0;
  int forceRefreshAccessTokenCalls = 0;
  int signInWithPasswordCalls = 0;
  int signUpWithPasswordCalls = 0;
  int continueWithEmailPasswordCalls = 0;
  int verifyEmailOtpCalls = 0;
  int resendVerificationEmailCalls = 0;
  int sendPasswordResetEmailCalls = 0;
  int updatePasswordCalls = 0;
  int signInWithGoogleCalls = 0;
  int signInWithAppleCalls = 0;
  int signOutCalls = 0;
  final List<bool> signOutRevokeRemoteHistory = <bool>[];
  String? lastSignedInEmail;
  String? lastUpdatedPassword;

  @override
  Stream<AuthSessionEvent> get sessionEvents => _eventsController.stream;

  @override
  AuthIdentity? get currentFormalUser => _formalUser;

  @override
  String? get currentGuestAccessToken =>
      _formalUser != null ? null : _guestAccessToken;

  /// Current active guest identity, if any.
  AuthIdentity? get currentGuestUser => _formalUser != null ? null : _guestUser;

  /// Directly emits an arbitrary [AuthSessionEvent] on [sessionEvents] and
  /// updates internal state accordingly for test scenarios.
  void emitSessionEvent(AuthSessionEvent event) {
    switch (event) {
      case AuthSessionRestored(:final identity) ||
          AuthSessionSignedIn(:final identity):
        _formalUser = identity;
        _guestUser = null;
        _guestAccessToken = null;
      case AuthAccountSwitched(:final next):
        _formalUser = next;
        _guestUser = null;
        _guestAccessToken = null;
      case AuthSessionSignedOut():
        _formalUser = null;
        _guestUser = null;
        _guestAccessToken = null;
      case AuthGuestReady(:final guest):
        _formalUser = null;
        _guestUser = guest;
      case AuthPasswordRecovery():
        break;
    }
    _eventsController.add(event);
  }

  /// Directly emits an error on [sessionEvents].
  void emitSessionError(Object error, [StackTrace? stackTrace]) {
    _eventsController.addError(error, stackTrace);
  }

  @override
  Future<AuthIdentity?> ensureGuestSession() async {
    ensureGuestSessionCalls++;
    if (_formalUser != null) return null;
    if (_guestUser != null) return _guestUser;
    final guest =
        nextGuestUser ??
        const AuthIdentity(
          userId: 'guest-user-1',
          isAnonymous: true,
          emailVerified: false,
          provider: 'anonymous',
        );
    _guestUser = guest;
    _guestAccessToken = nextGuestAccessToken ?? 'fake-guest-token';
    _eventsController.add(AuthSessionEvent.guestReady(guest));
    return guest;
  }

  @override
  Future<String?> refreshAndGetAccessToken({bool forceRefresh = false}) async {
    refreshAccessTokenCalls++;
    if (forceRefresh) {
      forceRefreshAccessTokenCalls++;
    }
    if (nextRefreshError != null) {
      throw nextRefreshError!;
    }
    if (forceRefresh && nextRefreshedAccessToken != null) {
      _formalAccessToken = nextRefreshedAccessToken;
    }
    if (_formalUser != null) return _formalAccessToken;
    return _guestAccessToken;
  }

  @override
  Future<AuthOutcome> signInWithPassword({
    required String email,
    required String password,
  }) async {
    signInWithPasswordCalls++;
    lastSignedInEmail = email.trim();
    final outcome =
        nextPasswordSignInOutcome ??
        AuthOutcome.authenticated(
          AuthIdentity(
            userId: 'email-user-1',
            isAnonymous: false,
            emailVerified: true,
            provider: 'email',
            email: email.trim().toLowerCase(),
          ),
        );
    _applyOutcome(outcome);
    return outcome;
  }

  @override
  Future<AuthOutcome> signUpWithPassword({
    required String email,
    required String password,
  }) async {
    signUpWithPasswordCalls++;
    final cleanEmail = email.trim();
    final outcome =
        nextSignUpOutcome ??
        AuthOutcome.emailVerificationRequired(
          cleanEmail,
          pending: PendingEmailVerification.forTtl(email: cleanEmail),
        );
    _applyOutcome(outcome);
    return outcome;
  }

  @override
  Future<AuthOutcome> continueWithEmailPassword({
    required String email,
    required String password,
  }) async {
    continueWithEmailPasswordCalls++;
    final outcome = await signInWithPassword(email: email, password: password);
    if (outcome case AuthFailedOutcome(:final failure)) {
      if (failure.kind == AuthFailureKind.invalidCredentials) {
        return signUpWithPassword(email: email, password: password);
      }
    }
    return outcome;
  }

  @override
  Future<AuthOutcome> verifyEmailOtp({
    required String email,
    required String token,
    required EmailOtpKind kind,
  }) async {
    verifyEmailOtpCalls++;
    final identity = AuthIdentity(
      userId: 'otp-user-1',
      isAnonymous: false,
      emailVerified: true,
      provider: 'email',
      email: email.trim().toLowerCase(),
    );
    final outcome = nextVerifyOtpOutcome ?? AuthOutcome.authenticated(identity);
    if (kind == EmailOtpKind.recovery) {
      if (outcome case AuthAuthenticated(:final identity)) {
        _eventsController.add(AuthSessionEvent.passwordRecovery(identity));
      }
    } else {
      _applyOutcome(outcome);
    }
    return outcome;
  }

  @override
  Future<void> resendVerificationEmail({required String email}) async {
    resendVerificationEmailCalls++;
    if (nextResendError != null) throw nextResendError!;
  }

  @override
  Future<void> sendPasswordResetEmail({required String email}) async {
    sendPasswordResetEmailCalls++;
    if (nextPasswordResetError != null) throw nextPasswordResetError!;
  }

  @override
  Future<void> updatePassword({required String newPassword}) async {
    updatePasswordCalls++;
    lastUpdatedPassword = newPassword;
    if (nextUpdatePasswordError != null) throw nextUpdatePasswordError!;
  }

  @override
  Future<AuthOutcome> signInWithGoogle() async {
    signInWithGoogleCalls++;
    final outcome =
        nextGoogleSignInOutcome ??
        const AuthOutcome.authenticated(
          AuthIdentity(
            userId: 'google-user-1',
            isAnonymous: false,
            emailVerified: true,
            provider: 'google',
            email: 'user@example.com',
          ),
        );
    _applyOutcome(outcome);
    return outcome;
  }

  @override
  Future<AuthOutcome> signInWithApple() async {
    signInWithAppleCalls++;
    final outcome =
        nextAppleSignInOutcome ??
        const AuthOutcome.authenticated(
          AuthIdentity(
            userId: 'apple-user-1',
            isAnonymous: false,
            emailVerified: true,
            provider: 'apple',
            email: 'user@privaterelay.appleid.com',
          ),
        );
    _applyOutcome(outcome);
    return outcome;
  }

  @override
  Future<void> signOut({bool revokeRemote = true}) async {
    signOutCalls++;
    signOutRevokeRemoteHistory.add(revokeRemote);
    if (nextSignOutError != null) throw nextSignOutError!;
    final previousId = _formalUser?.userId ?? _guestUser?.userId;
    _formalUser = null;
    _guestUser = null;
    _guestAccessToken = null;
    _eventsController.add(
      AuthSessionEvent.signedOut(previousUserId: previousId),
    );
  }

  void _applyOutcome(AuthOutcome outcome) {
    if (outcome case AuthAuthenticated(:final identity)) {
      final previous = _formalUser;
      final guestToken = _guestAccessToken;
      _formalUser = identity;
      _guestUser = null;
      _guestAccessToken = null;
      if (previous != null && previous.userId != identity.userId) {
        _eventsController.add(
          AuthSessionEvent.accountSwitched(previous: previous, next: identity),
        );
      } else if (previous == null) {
        _eventsController.add(
          AuthSessionEvent.signedIn(identity, guestAccessToken: guestToken),
        );
      }
    }
  }

  /// Closes the fake event stream controller.
  Future<void> dispose() => _eventsController.close();
}
