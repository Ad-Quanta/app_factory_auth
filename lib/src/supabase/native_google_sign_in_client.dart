import 'dart:async';

import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart'
    show MissingPluginException, PlatformException;
import 'package:google_sign_in/google_sign_in.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

import '../config/app_auth_config.dart';
import '../contracts/social_auth_client.dart';
import '../models/auth_failure.dart';
import '../models/auth_identity.dart';
import '../models/auth_outcome.dart';
import '../utils/auth_error_mapper.dart';

/// Delegate initializing the Google Sign-In SDK once per process.
typedef GoogleInitializeDelegate =
    Future<void> Function({String? clientId, required String serverClientId});

/// Delegate checking whether interactive Google authentication is supported.
typedef GoogleSupportsAuthenticateDelegate = bool Function();

/// Delegate triggering native Google account selection and returning the ID token.
typedef GoogleAuthenticateDelegate = Future<String?> Function();

/// Delegate clearing cached Google account selection on sign-out.
typedef GoogleSignOutDelegate = Future<void> Function();

/// Delegate exchanging a Google ID token for a Supabase identity.
typedef GoogleTokenExchangeDelegate =
    Future<AuthIdentity?> Function({required String idToken});

/// Native Google Sign-In client built on `google_sign_in ^7.2.0`.
///
/// Features:
/// - Single lazy `GoogleSignIn.instance.initialize` guard (retried if init fails).
/// - 30s timeout on Supabase ID-token exchange.
/// - Precise `aud` claim diagnostics on rejection instead of misclassifying every
///   HTTP 400 error as an audience mismatch.
/// - 4s bounded timeout on native `signOut()`.
class NativeGoogleSignInClient implements SocialAuthClient {
  /// Creates a [NativeGoogleSignInClient] backed by a [SupabaseClient].
  factory NativeGoogleSignInClient({
    required SupabaseClient supabaseClient,
    required AppAuthConfig config,
    AppLogger? logger,
  }) {
    final googleSignIn = GoogleSignIn.instance;
    return NativeGoogleSignInClient.custom(
      config: config,
      initialize: ({String? clientId, required String serverClientId}) {
        return googleSignIn.initialize(
          clientId: clientId,
          serverClientId: serverClientId,
        );
      },
      supportsAuthenticate: googleSignIn.supportsAuthenticate,
      authenticate: () async {
        final account = await googleSignIn.authenticate();
        return account.authentication.idToken;
      },
      exchangeIdToken: ({required String idToken}) async {
        final response = await supabaseClient.auth
            .signInWithIdToken(provider: OAuthProvider.google, idToken: idToken)
            .timeout(config.googleTokenExchangeTimeout);
        final user = response.session?.user ?? response.user;
        if (user == null || user.id.isEmpty) return null;
        return mapSupabaseUserToIdentity(user, fallbackProvider: 'google');
      },
      signOutDelegate: googleSignIn.signOut,
      logger: logger,
    );
  }

  /// Creates a [NativeGoogleSignInClient] with injectable delegates for testing.
  @visibleForTesting
  NativeGoogleSignInClient.custom({
    required AppAuthConfig config,
    required GoogleInitializeDelegate initialize,
    required GoogleSupportsAuthenticateDelegate supportsAuthenticate,
    required GoogleAuthenticateDelegate authenticate,
    required GoogleTokenExchangeDelegate exchangeIdToken,
    required GoogleSignOutDelegate signOutDelegate,
    AppLogger? logger,
  }) : _config = config,
       _initialize = initialize,
       _supportsAuthenticate = supportsAuthenticate,
       _authenticate = authenticate,
       _exchangeIdToken = exchangeIdToken,
       _signOutDelegate = signOutDelegate,
       _logger = logger;

  final AppAuthConfig _config;
  final GoogleInitializeDelegate _initialize;
  final GoogleSupportsAuthenticateDelegate _supportsAuthenticate;
  final GoogleAuthenticateDelegate _authenticate;
  final GoogleTokenExchangeDelegate _exchangeIdToken;
  final GoogleSignOutDelegate _signOutDelegate;
  final AppLogger? _logger;

  Future<void>? _initialization;
  Future<void>? _pendingSignOut;

  /// Whether a native Google `signOut()` operation is currently in flight.
  @visibleForTesting
  bool get hasPendingSignOut => _pendingSignOut != null;

  @override
  SocialAuthProvider get provider => SocialAuthProvider.google;

  @override
  Future<bool> isSupported() async {
    if (_config.googleWebClientId.trim().isEmpty) return false;
    try {
      await _ensureInitialized();
      return _supportsAuthenticate();
    } catch (_) {
      return false;
    }
  }

  Future<void> _ensureInitialized() {
    final existing = _initialization;
    if (existing != null) return existing;

    final webClientId = _config.googleWebClientId.trim();
    if (webClientId.isEmpty) {
      return Future<void>.error(
        const AuthFailure(
          kind: AuthFailureKind.configuration,
          code: 'GOOGLE_SIGN_IN_NOT_CONFIGURED',
          message: 'Google Web Client ID is not configured.',
        ),
      );
    }

    final iosClientId = _config.googleIosClientId.trim();
    final future =
        _initialize(
          clientId: iosClientId.isEmpty ? null : iosClientId,
          serverClientId: webClientId,
        ).catchError((Object error, StackTrace stackTrace) {
          _initialization = null;
          Error.throwWithStackTrace(error, stackTrace);
        });
    _initialization = future;
    return future;
  }

  @override
  Future<AuthOutcome> signIn() async {
    final watch = Stopwatch()..start();
    try {
      final pendingSignOut = _pendingSignOut;
      if (pendingSignOut != null) {
        try {
          await pendingSignOut.timeout(_config.googleSignOutTimeout);
        } catch (error, stackTrace) {
          _logger?.warn(
            'auth.google',
            'Pending Google signOut failed or timed out before signIn; continuing',
            error: error,
            stackTrace: stackTrace,
          );
        }
      }

      await _ensureInitialized();
      if (!_supportsAuthenticate()) {
        return const AuthOutcome.failure(
          AuthFailure(
            kind: AuthFailureKind.unsupported,
            code: 'GOOGLE_SIGN_IN_UNSUPPORTED',
            message: 'Google sign-in is not available on this device.',
          ),
        );
      }

      final idToken = await _authenticate();
      if (idToken == null || idToken.isEmpty) {
        return const AuthOutcome.failure(
          AuthFailure(
            kind: AuthFailureKind.configuration,
            code: 'GOOGLE_ID_TOKEN_MISSING',
            message: 'Google sign-in did not return an ID token.',
          ),
        );
      }

      final identity = await _exchangeTokenWithDiagnostics(idToken, watch);
      if (identity == null) {
        return const AuthOutcome.failure(
          AuthFailure(
            kind: AuthFailureKind.unknown,
            code: 'INVALID_AUTH_SESSION',
            message: 'Google sign-in did not establish a session.',
          ),
        );
      }

      _logger?.info(
        'auth.google',
        'Google sign-in succeeded durationMs=${watch.elapsedMilliseconds}',
      );
      return AuthOutcome.authenticated(identity);
    } on AuthFailure catch (failure) {
      if (failure.kind == AuthFailureKind.cancelled) {
        return const AuthOutcome.cancelled();
      }
      return AuthOutcome.failure(failure);
    } on GoogleSignInException catch (error) {
      final failure = _mapGoogleException(error);
      if (failure.kind == AuthFailureKind.cancelled) {
        return const AuthOutcome.cancelled();
      }
      _logger?.warn(
        'auth.google',
        'Google sign-in failed code=${failure.code} raw=${error.code.name}',
      );
      return AuthOutcome.failure(failure);
    } on PlatformException catch (error) {
      final failure = mapAuthException(error);
      if (failure.kind == AuthFailureKind.cancelled) {
        return const AuthOutcome.cancelled();
      }
      _logger?.warn(
        'auth.google',
        'Google sign-in platform error code=${failure.code}',
      );
      return AuthOutcome.failure(failure);
    } on MissingPluginException {
      return const AuthOutcome.failure(
        AuthFailure(
          kind: AuthFailureKind.unsupported,
          code: 'GOOGLE_SIGN_IN_UNSUPPORTED',
          message: 'Google sign-in is not available on this device.',
        ),
      );
    } on UnsupportedError {
      return const AuthOutcome.failure(
        AuthFailure(
          kind: AuthFailureKind.unsupported,
          code: 'GOOGLE_SIGN_IN_UNSUPPORTED',
          message: 'Google sign-in is not available on this device.',
        ),
      );
    } catch (error, stackTrace) {
      final failure = mapAuthException(error);
      _logger?.warn(
        'auth.google',
        'Google sign-in error code=${failure.code}',
        error: error,
        stackTrace: stackTrace,
      );
      return AuthOutcome.failure(failure);
    }
  }

  Future<AuthIdentity?> _exchangeTokenWithDiagnostics(
    String idToken,
    Stopwatch watch,
  ) async {
    try {
      return await _exchangeIdToken(idToken: idToken);
    } on TimeoutException {
      _logger?.warn(
        'auth.google',
        'Google token exchange timed out durationMs=${watch.elapsedMilliseconds}',
      );
      throw const AuthFailure(
        kind: AuthFailureKind.timeout,
        code: 'GOOGLE_TOKEN_EXCHANGE_TIMEOUT',
        message: 'Google sign-in timed out. Please try again.',
      );
    } on AuthException catch (error) {
      final failure = _classifyTokenExchangeAuthException(error, idToken);
      throw failure;
    }
  }

  AuthFailure _classifyTokenExchangeAuthException(
    AuthException error,
    String idToken,
  ) {
    if (isAuthNetworkError(error)) {
      return const AuthFailure(
        kind: AuthFailureKind.network,
        code: 'AUTH_NETWORK_ERROR',
        message: 'Check your connection and try again.',
      );
    }

    final code = error.code?.toLowerCase() ?? '';
    final msg = error.message.toLowerCase();
    final status = int.tryParse(error.statusCode ?? '');
    final claims = readUnverifiedJwtClaims(idToken);
    final aud = claims?['aud']?.toString().trim();

    final expectedAudiences = <String>{
      if (_config.googleWebClientId.trim().isNotEmpty)
        _config.googleWebClientId.trim(),
      if (_config.googleIosClientId.trim().isNotEmpty)
        _config.googleIosClientId.trim(),
    };

    final hasExplicitAudienceMessage =
        code == 'unexpected_audience' ||
        msg.contains('unacceptable audience') ||
        msg.contains('audience');

    final hasHttp400ClientMismatch =
        error.statusCode == '400' &&
        (msg.contains('client_id') ||
            msg.contains('client id') ||
            (aud != null &&
                aud.isNotEmpty &&
                expectedAudiences.isNotEmpty &&
                !expectedAudiences.contains(aud)));

    if (hasExplicitAudienceMessage || hasHttp400ClientMismatch) {
      _logger?.warn(
        'auth.google',
        'Google token audience mismatch code=$code status=${error.statusCode} '
            'aud=${aud ?? '-'}',
      );
      return AuthFailure(
        kind: AuthFailureKind.configuration,
        code: 'GOOGLE_AUDIENCE_MISMATCH',
        message: 'Google sign-in client ID configuration mismatch in Supabase.',
        statusCode: status,
      );
    }

    if (code == 'provider_disabled') {
      _logger?.warn(
        'auth.google',
        'Google provider disabled in Supabase status=${error.statusCode}',
      );
      return AuthFailure(
        kind: AuthFailureKind.configuration,
        code: 'GOOGLE_PROVIDER_DISABLED',
        message: 'Google sign-in is not enabled in Supabase.',
        statusCode: status,
      );
    }

    final mapped = mapAuthException(error);
    _logger?.warn(
      'auth.google',
      'Google token exchange rejected code=$code status=${error.statusCode} '
          'aud=${aud ?? '-'} mapped=${mapped.code}',
    );
    if (error.statusCode == '400' && mapped.kind == AuthFailureKind.unknown) {
      return AuthFailure(
        kind: AuthFailureKind.invalidCredentials,
        code: 'GOOGLE_TOKEN_REJECTED',
        message: 'Google sign-in token was rejected.',
        statusCode: status,
      );
    }
    return mapped;
  }

  @override
  Future<void> signOut() {
    final watch = Stopwatch()..start();
    late final Future<void> runFuture;
    runFuture = _runSignOut(watch).whenComplete(() {
      if (identical(_pendingSignOut, runFuture)) {
        _pendingSignOut = null;
      }
    });
    _pendingSignOut = runFuture;
    return runFuture;
  }

  Future<void> _runSignOut(Stopwatch watch) async {
    try {
      await _ensureInitialized().timeout(_config.googleSignOutTimeout);
      await _signOutDelegate().timeout(_config.googleSignOutTimeout);
      _logger?.debug(
        'auth.google',
        'Google signOut completed durationMs=${watch.elapsedMilliseconds}',
      );
    } on TimeoutException catch (error, stackTrace) {
      _logger?.warn(
        'auth.google',
        'Google signOut timed out durationMs=${watch.elapsedMilliseconds}',
        error: error,
        stackTrace: stackTrace,
      );
      throw const AuthFailure(
        kind: AuthFailureKind.timeout,
        code: 'GOOGLE_SIGN_OUT_TIMEOUT',
        message: 'Google sign-out timed out.',
      );
    } on GoogleSignInException catch (error) {
      final failure = _mapGoogleException(error);
      _logger?.warn(
        'auth.google',
        'Google signOut failed code=${failure.code}',
      );
      throw failure;
    } on PlatformException catch (error) {
      throw mapAuthException(error);
    } catch (error, stackTrace) {
      final failure = mapAuthException(error);
      _logger?.warn(
        'auth.google',
        'Google signOut error code=${failure.code}',
        error: error,
        stackTrace: stackTrace,
      );
      throw failure;
    }
  }

  AuthFailure _mapGoogleException(GoogleSignInException error) {
    final description = error.description?.toLowerCase() ?? '';
    if (description.contains('network') || description.contains(': 7')) {
      return const AuthFailure(
        kind: AuthFailureKind.network,
        code: 'GOOGLE_SIGN_IN_NETWORK_ERROR',
        message: 'Check your connection and try again.',
      );
    }
    if (description.contains(': 10') ||
        description.contains('developer_error')) {
      return const AuthFailure(
        kind: AuthFailureKind.configuration,
        code: 'GOOGLE_SIGN_IN_NOT_CONFIGURED',
        message: 'Google sign-in is not configured for this build.',
      );
    }
    return switch (error.code) {
      GoogleSignInExceptionCode.canceled => const AuthFailure(
        kind: AuthFailureKind.cancelled,
        code: 'GOOGLE_SIGN_IN_CANCELLED',
        message: 'Google sign-in was cancelled.',
      ),
      GoogleSignInExceptionCode.clientConfigurationError ||
      GoogleSignInExceptionCode.providerConfigurationError => const AuthFailure(
        kind: AuthFailureKind.configuration,
        code: 'GOOGLE_SIGN_IN_NOT_CONFIGURED',
        message: 'Google sign-in is not configured for this build.',
      ),
      GoogleSignInExceptionCode.uiUnavailable => const AuthFailure(
        kind: AuthFailureKind.unsupported,
        code: 'GOOGLE_SIGN_IN_UI_UNAVAILABLE',
        message: 'Google sign-in is not available on this device.',
      ),
      _ => const AuthFailure(
        kind: AuthFailureKind.unknown,
        code: 'GOOGLE_SIGN_IN_FAILED',
        message: 'We could not complete Google sign-in. Please try again.',
      ),
    };
  }
}
