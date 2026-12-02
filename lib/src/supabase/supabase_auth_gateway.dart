import 'dart:async';

import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:flutter/foundation.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

import '../config/app_auth_config.dart';
import '../contracts/auth_gateway.dart';
import '../contracts/social_auth_client.dart';
import '../models/auth_failure.dart';
import '../models/auth_identity.dart';
import '../models/auth_outcome.dart';
import '../models/auth_session_event.dart';
import '../models/pending_email_verification.dart';
import '../utils/auth_error_mapper.dart';
import '../utils/email_link_failure.dart';
import 'native_apple_sign_in_client.dart';
import 'native_google_sign_in_client.dart';
import 'supabase_guest_bootstrap.dart';

/// Thin abstraction over Supabase GoTrue operations so [SupabaseAuthGateway]
/// can be verified deterministically in unit tests without a live backend.
@visibleForTesting
abstract interface class SupabaseAuthAdapter {
  User? get currentUser;
  Session? get currentSession;
  Stream<AuthState> get onAuthStateChange;

  Future<AuthResponse> refreshSession();
  Future<AuthResponse> signInWithPassword({
    required String email,
    required String password,
  });
  Future<AuthResponse> signUp({
    required String email,
    required String password,
    String? emailRedirectTo,
  });
  Future<AuthResponse> verifyOtp({
    required String email,
    required String token,
    required OtpType type,
  });
  Future<void> resendSignup({required String email, String? emailRedirectTo});
  Future<void> resetPasswordForEmail(String email, {String? redirectTo});
  Future<UserResponse> updatePassword(String newPassword);
  Future<void> signOut({required SignOutScope scope});
}

class _LiveSupabaseAuthAdapter implements SupabaseAuthAdapter {
  _LiveSupabaseAuthAdapter(this._client);

  final SupabaseClient _client;

  @override
  User? get currentUser => _client.auth.currentUser;

  @override
  Session? get currentSession => _client.auth.currentSession;

  @override
  Stream<AuthState> get onAuthStateChange => _client.auth.onAuthStateChange;

  @override
  Future<AuthResponse> refreshSession() => _client.auth.refreshSession();

  @override
  Future<AuthResponse> signInWithPassword({
    required String email,
    required String password,
  }) => _client.auth.signInWithPassword(email: email, password: password);

  @override
  Future<AuthResponse> signUp({
    required String email,
    required String password,
    String? emailRedirectTo,
  }) => _client.auth.signUp(
    email: email,
    password: password,
    emailRedirectTo: emailRedirectTo,
  );

  @override
  Future<AuthResponse> verifyOtp({
    required String email,
    required String token,
    required OtpType type,
  }) => _client.auth.verifyOTP(email: email, token: token, type: type);

  @override
  Future<void> resendSignup({required String email, String? emailRedirectTo}) =>
      _client.auth.resend(
        type: OtpType.signup,
        email: email,
        emailRedirectTo: emailRedirectTo,
      );

  @override
  Future<void> resetPasswordForEmail(String email, {String? redirectTo}) =>
      _client.auth.resetPasswordForEmail(email, redirectTo: redirectTo);

  @override
  Future<UserResponse> updatePassword(String newPassword) =>
      _client.auth.updateUser(UserAttributes(password: newPassword));

  @override
  Future<void> signOut({required SignOutScope scope}) =>
      _client.auth.signOut(scope: scope);
}

/// Supabase-backed implementation of [AuthGateway].
///
/// The host application owns `Supabase.initialize(...)` and injects the
/// initialized [SupabaseClient] together with [AppAuthConfig].
class SupabaseAuthGateway implements AuthGateway {
  /// Creates a [SupabaseAuthGateway] wired to an initialized [SupabaseClient].
  factory SupabaseAuthGateway({
    required SupabaseClient supabaseClient,
    required AppAuthConfig config,
    SocialAuthClient? googleClient,
    SocialAuthClient? appleClient,
    SupabaseGuestBootstrap? guestBootstrap,
    AppLogger? logger,
    DateTime Function()? now,
  }) {
    return SupabaseAuthGateway.withAdapter(
      adapter: _LiveSupabaseAuthAdapter(supabaseClient),
      config: config,
      googleClient:
          googleClient ??
          NativeGoogleSignInClient(
            supabaseClient: supabaseClient,
            config: config,
            logger: logger,
          ),
      appleClient:
          appleClient ??
          NativeAppleSignInClient(
            supabaseClient: supabaseClient,
            config: config,
            logger: logger,
          ),
      guestBootstrap:
          guestBootstrap ??
          SupabaseGuestBootstrap(supabaseClient, logger: logger),
      logger: logger,
      now: now,
    );
  }

  /// Creates a [SupabaseAuthGateway] with an injectable [SupabaseAuthAdapter]
  /// for deterministic unit testing.
  @visibleForTesting
  SupabaseAuthGateway.withAdapter({
    required SupabaseAuthAdapter adapter,
    required AppAuthConfig config,
    required SocialAuthClient googleClient,
    required SocialAuthClient appleClient,
    required SupabaseGuestBootstrap guestBootstrap,
    AppLogger? logger,
    DateTime Function()? now,
  }) : _adapter = adapter,
       _config = config,
       _googleClient = googleClient,
       _appleClient = appleClient,
       _guestBootstrap = guestBootstrap,
       _logger = logger,
       _now = now ?? DateTime.now {
    _seedInitialSessionSnapshot();
    _authSubscription = _adapter.onAuthStateChange.listen(
      _handleAuthStateEvent,
      onError: _handleAuthStreamError,
    );
  }

  final SupabaseAuthAdapter _adapter;
  final AppAuthConfig _config;
  final SocialAuthClient _googleClient;
  final SocialAuthClient _appleClient;
  final SupabaseGuestBootstrap _guestBootstrap;
  final AppLogger? _logger;
  final DateTime Function() _now;

  final StreamController<AuthSessionEvent> _sessionEventsController =
      StreamController<AuthSessionEvent>.broadcast();

  late final StreamSubscription<AuthState> _authSubscription;

  AuthIdentity? _lastFormalUser;
  String? _lastGuestAccessToken;
  String? _lastGuestUserId;
  bool _holdingRecovery = false;
  bool _disposed = false;
  Future<String?>? _refreshInFlight;

  void _seedInitialSessionSnapshot() {
    final user = _adapter.currentUser;
    final session = _adapter.currentSession;
    if (user == null) return;
    if (user.isAnonymous) {
      _lastGuestUserId = user.id;
      _lastGuestAccessToken = session?.accessToken;
      return;
    }
    if (isFormalVerifiedUser(
      user,
      requireEmailVerification: _config.requireEmailVerification,
    )) {
      _lastFormalUser = mapSupabaseUserToIdentity(user);
    }
  }

  @override
  Stream<AuthSessionEvent> get sessionEvents => _sessionEventsController.stream;

  @override
  AuthIdentity? get currentFormalUser {
    if (_holdingRecovery) return null;
    final user = _adapter.currentUser;
    if (user == null) return null;
    if (!isFormalVerifiedUser(
      user,
      requireEmailVerification: _config.requireEmailVerification,
    )) {
      return null;
    }
    return mapSupabaseUserToIdentity(user);
  }

  @override
  String? get currentGuestAccessToken {
    final user = _adapter.currentUser;
    if (user == null || !user.isAnonymous) return null;
    return _adapter.currentSession?.accessToken;
  }

  @override
  Future<AuthIdentity?> ensureGuestSession() async {
    if (!_config.enableGuestSession) return null;
    final guest = await _guestBootstrap.ensureGuestSession();
    if (guest != null && guest.isAnonymous) {
      final isNewGuest = _lastGuestUserId != guest.userId;
      _lastGuestUserId = guest.userId;
      _lastGuestAccessToken = _adapter.currentSession?.accessToken;
      if (isNewGuest && !_disposed) {
        _sessionEventsController.add(AuthSessionEvent.guestReady(guest));
      }
    }
    return guest;
  }

  @override
  Future<String?> refreshAndGetAccessToken({bool forceRefresh = false}) async {
    final session = _adapter.currentSession;
    if (session == null) return null;

    if (!forceRefresh && _hasSufficientRemainingLifetime(session)) {
      return session.accessToken;
    }

    return _refreshInFlight ??=
        _runTokenRefresh(
          priorSession: session,
          forceRefresh: forceRefresh,
        ).whenComplete(() {
          _refreshInFlight = null;
        });
  }

  Future<String?> _runTokenRefresh({
    required Session priorSession,
    required bool forceRefresh,
  }) async {
    try {
      final response = await _adapter.refreshSession();
      final refreshed = response.session ?? _adapter.currentSession;
      if (refreshed == null || _isSessionExpired(refreshed)) {
        return null;
      }
      return refreshed.accessToken;
    } catch (error, stackTrace) {
      if (isPermanentSessionInvalidError(error)) {
        _logger?.warn(
          'auth.token',
          'Refresh token permanently invalid; clearing local session',
        );
        await _clearLocalSessionOnly();
        return null;
      }

      if (forceRefresh) {
        _logger?.warn(
          'auth.token',
          'Forced token refresh failed errorType=${error.runtimeType}',
          error: error,
          stackTrace: stackTrace,
        );
        return null;
      }

      // Never silently return an already-expired old token when refresh fails.
      if (_isSessionExpired(priorSession)) {
        _logger?.warn(
          'auth.token',
          'Token refresh failed and cached token is already expired',
        );
        return null;
      }

      _logger?.debug(
        'auth.token',
        'Transient token refresh error while cached token remains valid',
      );
      return priorSession.accessToken;
    }
  }

  bool _hasSufficientRemainingLifetime(Session session) {
    final expiresAt = _resolveExpiresAt(session);
    if (expiresAt == null) return true;
    return expiresAt.isAfter(_now().add(_config.tokenRefreshLeeway));
  }

  bool _isSessionExpired(Session session) {
    final expiresAt = _resolveExpiresAt(session);
    if (expiresAt == null) return false;
    return !expiresAt.isAfter(_now());
  }

  DateTime? _resolveExpiresAt(Session session) {
    final seconds = session.expiresAt;
    if (seconds != null) {
      return DateTime.fromMillisecondsSinceEpoch(seconds * 1000, isUtc: true);
    }
    final claims = readUnverifiedJwtClaims(session.accessToken);
    final exp = claims?['exp'];
    if (exp is num) {
      return DateTime.fromMillisecondsSinceEpoch(
        exp.toInt() * 1000,
        isUtc: true,
      );
    }
    return null;
  }

  @override
  Future<AuthOutcome> signInWithPassword({
    required String email,
    required String password,
  }) async {
    final cleanEmail = email.trim();
    final priorGuestToken = currentGuestAccessToken ?? _lastGuestAccessToken;
    try {
      final response = await _adapter.signInWithPassword(
        email: cleanEmail,
        password: password,
      );
      final user = response.user ?? response.session?.user;
      if (user == null) {
        return const AuthOutcome.failure(
          AuthFailure(
            kind: AuthFailureKind.unknown,
            code: 'INVALID_AUTH_SESSION',
            message: 'Sign-in returned no user.',
          ),
        );
      }

      if (!isFormalVerifiedUser(
        user,
        requireEmailVerification: _config.requireEmailVerification,
      )) {
        await _clearLocalSessionOnly();
        return AuthOutcome.emailVerificationRequired(
          cleanEmail,
          pending: PendingEmailVerification.forTtl(
            email: cleanEmail,
            now: _now(),
          ),
        );
      }

      final identity = mapSupabaseUserToIdentity(
        user,
        fallbackProvider: 'email',
      );
      _commitFormalIdentity(identity, guestTokenOverride: priorGuestToken);
      return AuthOutcome.authenticated(identity);
    } catch (error, stackTrace) {
      final failure = mapAuthException(error);
      if (failure.kind == AuthFailureKind.emailNotConfirmed) {
        await _resendQuietly(cleanEmail);
        return AuthOutcome.emailVerificationRequired(
          cleanEmail,
          pending: PendingEmailVerification.forTtl(
            email: cleanEmail,
            now: _now(),
          ),
        );
      }
      _logger?.warn(
        'auth.password',
        'Password sign-in failed code=${failure.code}',
        error: error,
        stackTrace: stackTrace,
      );
      return AuthOutcome.failure(failure);
    }
  }

  @override
  Future<AuthOutcome> signUpWithPassword({
    required String email,
    required String password,
  }) async {
    final cleanEmail = email.trim();
    final priorGuestToken = currentGuestAccessToken ?? _lastGuestAccessToken;
    try {
      final response = await _adapter.signUp(
        email: cleanEmail,
        password: password,
        emailRedirectTo:
            _config.emailRedirectUri ?? _config.browserOAuthRedirectUri,
      );
      final user = response.user;
      if (user == null) {
        return const AuthOutcome.failure(
          AuthFailure(
            kind: AuthFailureKind.unknown,
            code: 'SIGN_UP_FAILED',
            message: 'Sign-up failed to create an account.',
          ),
        );
      }

      // Supabase returns an obfuscated placeholder user with empty identities
      // when an account already exists and email confirmation is enabled.
      final identities = user.identities;
      if (identities != null && identities.isEmpty) {
        return const AuthOutcome.failure(
          AuthFailure(
            kind: AuthFailureKind.accountExists,
            code: 'ACCOUNT_EXISTS',
            message: 'An account already exists for this email.',
          ),
        );
      }

      if (response.session != null &&
          isFormalVerifiedUser(
            user,
            requireEmailVerification: _config.requireEmailVerification,
          )) {
        final identity = mapSupabaseUserToIdentity(
          user,
          fallbackProvider: 'email',
        );
        _commitFormalIdentity(identity, guestTokenOverride: priorGuestToken);
        return AuthOutcome.authenticated(identity);
      }

      if (response.session != null && _config.requireEmailVerification) {
        await _clearLocalSessionOnly();
      }

      return AuthOutcome.emailVerificationRequired(
        cleanEmail,
        pending: PendingEmailVerification.forTtl(
          email: cleanEmail,
          now: _now(),
        ),
      );
    } catch (error, stackTrace) {
      final failure = mapAuthException(error);
      _logger?.warn(
        'auth.password',
        'Password sign-up failed code=${failure.code}',
        error: error,
        stackTrace: stackTrace,
      );
      return AuthOutcome.failure(failure);
    }
  }

  @override
  Future<AuthOutcome> continueWithEmailPassword({
    required String email,
    required String password,
  }) async {
    final signInOutcome = await signInWithPassword(
      email: email,
      password: password,
    );
    switch (signInOutcome) {
      case AuthAuthenticated() ||
          AuthEmailVerificationRequired() ||
          AuthCancelled():
        return signInOutcome;
      case AuthFailedOutcome(:final failure):
        if (failure.kind != AuthFailureKind.invalidCredentials) {
          return signInOutcome;
        }
    }

    final signUpOutcome = await signUpWithPassword(
      email: email,
      password: password,
    );
    if (signUpOutcome case AuthFailedOutcome(:final failure)) {
      if (failure.kind == AuthFailureKind.accountExists) {
        // Account already existed, meaning the original sign-in attempt had
        // an incorrect password.
        return const AuthOutcome.failure(
          AuthFailure(
            kind: AuthFailureKind.invalidCredentials,
            code: 'INVALID_CREDENTIALS',
            message: 'Email or password is incorrect.',
          ),
        );
      }
    }
    return signUpOutcome;
  }

  @override
  Future<AuthOutcome> verifyEmailOtp({
    required String email,
    required String token,
    required EmailOtpKind kind,
  }) async {
    final cleanEmail = email.trim();
    final cleanToken = token.trim();
    final priorGuestToken = currentGuestAccessToken ?? _lastGuestAccessToken;

    final otpType = switch (kind) {
      EmailOtpKind.signup => OtpType.signup,
      EmailOtpKind.recovery => OtpType.recovery,
      EmailOtpKind.emailChange => OtpType.emailChange,
    };

    try {
      if (kind == EmailOtpKind.recovery) {
        _holdingRecovery = true;
      }

      final response = await _adapter.verifyOtp(
        email: cleanEmail,
        token: cleanToken,
        type: otpType,
      );
      final user = response.session?.user ?? response.user;
      if (user == null) {
        if (kind == EmailOtpKind.recovery) {
          _holdingRecovery = false;
        }
        return const AuthOutcome.failure(
          AuthFailure(
            kind: AuthFailureKind.invalidCredentials,
            code: 'OTP_INVALID_OR_EXPIRED',
            message: 'Verification code is invalid or has expired.',
          ),
        );
      }

      final identity = mapSupabaseUserToIdentity(
        user,
        fallbackProvider: 'email',
      );

      if (kind == EmailOtpKind.recovery) {
        if (!_disposed) {
          _sessionEventsController.add(
            AuthSessionEvent.passwordRecovery(identity),
          );
        }
        return AuthOutcome.authenticated(identity);
      }

      _commitFormalIdentity(identity, guestTokenOverride: priorGuestToken);
      return AuthOutcome.authenticated(identity);
    } catch (error, stackTrace) {
      if (kind == EmailOtpKind.recovery) {
        _holdingRecovery = false;
      }
      final failure = mapAuthException(error);
      _logger?.warn(
        'auth.otp',
        'OTP verification failed kind=${kind.name} code=${failure.code}',
        error: error,
        stackTrace: stackTrace,
      );
      return AuthOutcome.failure(failure);
    }
  }

  @override
  Future<void> resendVerificationEmail({required String email}) async {
    try {
      await _adapter.resendSignup(
        email: email.trim(),
        emailRedirectTo:
            _config.emailRedirectUri ?? _config.browserOAuthRedirectUri,
      );
    } catch (error) {
      throw mapAuthException(error);
    }
  }

  @override
  Future<void> sendPasswordResetEmail({required String email}) async {
    try {
      await _adapter.resetPasswordForEmail(
        email.trim(),
        redirectTo: _config.emailRedirectUri ?? _config.browserOAuthRedirectUri,
      );
    } catch (error) {
      throw mapAuthException(error);
    }
  }

  @override
  Future<void> updatePassword({required String newPassword}) async {
    try {
      final response = await _adapter.updatePassword(newPassword);
      final wasHoldingRecovery = _holdingRecovery;
      _holdingRecovery = false;

      if (wasHoldingRecovery) {
        final user = response.user ?? _adapter.currentUser;
        if (user != null &&
            isFormalVerifiedUser(
              user,
              requireEmailVerification: _config.requireEmailVerification,
            )) {
          _commitFormalIdentity(
            mapSupabaseUserToIdentity(user, fallbackProvider: 'email'),
          );
        }
      }
    } catch (error) {
      throw mapAuthException(error);
    }
  }

  @override
  Future<AuthOutcome> signInWithGoogle() async {
    final priorGuestToken = currentGuestAccessToken ?? _lastGuestAccessToken;
    final outcome = await _googleClient.signIn();
    if (outcome case AuthAuthenticated(:final identity)) {
      _commitFormalIdentity(identity, guestTokenOverride: priorGuestToken);
    }
    return outcome;
  }

  @override
  Future<AuthOutcome> signInWithApple() async {
    final priorGuestToken = currentGuestAccessToken ?? _lastGuestAccessToken;
    final outcome = await _appleClient.signIn();
    if (outcome case AuthAuthenticated(:final identity)) {
      _commitFormalIdentity(identity, guestTokenOverride: priorGuestToken);
    }
    return outcome;
  }

  @override
  Future<void> signOut({bool revokeRemote = true}) async {
    final previousFormalId =
        _lastFormalUser?.userId ?? currentFormalUser?.userId;
    final previousGuestId = _lastGuestUserId;
    final isGoogle =
        isGoogleSupabaseUser(_adapter.currentUser) ||
        (_lastFormalUser?.isGoogle ?? false);

    if (isGoogle) {
      unawaited(() async {
        try {
          await _googleClient.signOut().timeout(_config.googleSignOutTimeout);
        } catch (error, stackTrace) {
          _logger?.warn(
            'auth.sign_out',
            'Google signOut best-effort errorType=${error.runtimeType}',
            error: error,
            stackTrace: stackTrace,
          );
        }
      }());
    }

    final scope =
        revokeRemote && _config.signOutScope == AuthSignOutScope.global
        ? SignOutScope.global
        : SignOutScope.local;
    unawaited(() async {
      try {
        await _adapter
            .signOut(scope: scope)
            .timeout(_config.remoteSignOutTimeout);
      } catch (error, stackTrace) {
        _logger?.warn(
          'auth.sign_out',
          'Remote signOut best-effort errorType=${error.runtimeType}',
          error: error,
          stackTrace: stackTrace,
        );
      }
    }());

    _holdingRecovery = false;
    _lastGuestAccessToken = null;
    _lastGuestUserId = null;

    if (previousFormalId != null || _lastFormalUser != null) {
      _lastFormalUser = null;
      _emitSignedOut(previousFormalId ?? previousGuestId);
    } else if (previousGuestId != null) {
      _emitSignedOut(previousGuestId);
    }
  }

  void _handleAuthStateEvent(AuthState authState) {
    if (_disposed) return;

    final event = authState.event;
    final session = authState.session;
    final user = session?.user ?? _adapter.currentUser;

    if (event == AuthChangeEvent.passwordRecovery) {
      _holdingRecovery = true;
      if (user != null && !user.isAnonymous) {
        _sessionEventsController.add(
          AuthSessionEvent.passwordRecovery(mapSupabaseUserToIdentity(user)),
        );
      }
      return;
    }

    if (event == AuthChangeEvent.signedOut || user == null) {
      final prevId = _lastFormalUser?.userId;
      _holdingRecovery = false;
      _lastFormalUser = null;
      _lastGuestAccessToken = null;
      _lastGuestUserId = null;
      if (prevId != null) {
        _emitSignedOut(prevId);
      }
      return;
    }

    if (user.isAnonymous) {
      final prevFormalId = _lastFormalUser?.userId;
      _holdingRecovery = false;
      _lastFormalUser = null;
      final isNewGuest = _lastGuestUserId != user.id;
      _lastGuestUserId = user.id;
      _lastGuestAccessToken = session?.accessToken;
      if (prevFormalId != null) {
        _emitSignedOut(prevFormalId);
      }
      if (isNewGuest) {
        _sessionEventsController.add(
          AuthSessionEvent.guestReady(
            mapSupabaseUserToIdentity(user, fallbackProvider: 'anonymous'),
          ),
        );
      }
      return;
    }

    if (_holdingRecovery) {
      return;
    }

    if (!isFormalVerifiedUser(
      user,
      requireEmailVerification: _config.requireEmailVerification,
    )) {
      return;
    }

    final identity = mapSupabaseUserToIdentity(user);

    if (event == AuthChangeEvent.initialSession) {
      _lastFormalUser = identity;
      _sessionEventsController.add(AuthSessionEvent.restored(identity));
      return;
    }

    _commitFormalIdentity(identity);
  }

  void _commitFormalIdentity(AuthIdentity next, {String? guestTokenOverride}) {
    if (_disposed) return;
    final previous = _lastFormalUser;
    if (previous != null && previous.userId == next.userId) {
      _lastFormalUser = next;
      return;
    }

    if (previous != null && previous.userId != next.userId) {
      _lastFormalUser = next;
      _lastGuestAccessToken = null;
      _lastGuestUserId = null;
      _sessionEventsController.add(
        AuthSessionEvent.accountSwitched(previous: previous, next: next),
      );
      return;
    }

    final guestToken = guestTokenOverride ?? _lastGuestAccessToken;
    _lastFormalUser = next;
    _lastGuestAccessToken = null;
    _lastGuestUserId = null;
    _sessionEventsController.add(
      AuthSessionEvent.signedIn(
        next,
        guestAccessToken: (guestToken != null && guestToken.isNotEmpty)
            ? guestToken
            : null,
      ),
    );
  }

  void _emitSignedOut(String? previousUserId) {
    if (_disposed) return;
    _sessionEventsController.add(
      AuthSessionEvent.signedOut(previousUserId: previousUserId),
    );
  }

  void _handleAuthStreamError(Object error, StackTrace stackTrace) {
    if (_disposed) return;
    // Filter transient network errors from Supabase's background refresh ticker
    // so offline devices never turn into unhandled zone exceptions.
    if (isAuthNetworkError(error)) {
      _logger?.debug(
        'auth.stream',
        'Filtered transient auth stream network error errorType=${error.runtimeType}',
      );
      return;
    }

    final failure = matchEmailLinkFailure(error) ?? mapAuthException(error);
    _logger?.warn('auth.stream', 'Auth stream error code=${failure.code}');
    if (_sessionEventsController.hasListener) {
      _sessionEventsController.addError(failure, stackTrace);
    }
  }

  Future<void> _clearLocalSessionOnly() async {
    try {
      await _adapter.signOut(scope: SignOutScope.local);
    } catch (_) {}
  }

  Future<void> _resendQuietly(String email) async {
    try {
      await _adapter.resendSignup(
        email: email,
        emailRedirectTo:
            _config.emailRedirectUri ?? _config.browserOAuthRedirectUri,
      );
    } catch (_) {}
  }

  /// Releases stream resources held by this gateway.
  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    await _authSubscription.cancel();
    await _sessionEventsController.close();
  }
}
