import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart'
    show MissingPluginException, PlatformException;
import 'package:flutter/widgets.dart';
import 'package:sign_in_with_apple/sign_in_with_apple.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

import '../config/app_auth_config.dart';
import '../contracts/social_auth_client.dart';
import '../models/auth_failure.dart';
import '../models/auth_identity.dart';
import '../models/auth_outcome.dart';
import '../utils/auth_error_mapper.dart';

/// Credential returned by native iOS Sign in with Apple.
@immutable
class AppleCredentialPayload {
  /// Creates an [AppleCredentialPayload].
  const AppleCredentialPayload({
    required this.identityToken,
    this.givenName,
    this.familyName,
  });

  final String? identityToken;
  final String? givenName;
  final String? familyName;
}

typedef AppleAvailabilityDelegate = Future<bool> Function();
typedef AppleRawNonceGenerator = String Function();
typedef AppleCredentialDelegate =
    Future<AppleCredentialPayload> Function({required String hashedNonce});
typedef AppleTokenExchangeDelegate =
    Future<AuthIdentity?> Function({
      required String idToken,
      required String rawNonce,
    });
typedef AppleNamePersistDelegate = Future<void> Function(String fullName);
typedef AppleBrowserLaunchDelegate =
    Future<bool> Function({String? redirectTo});
typedef AppleAuthIdentityStreamProvider = Stream<AuthIdentity?> Function();
typedef LifecycleObserverAdd = void Function(WidgetsBindingObserver observer);
typedef LifecycleObserverRemove =
    void Function(WidgetsBindingObserver observer);

/// Apple Sign-In client supporting iOS-native Sign in with Apple (RawNonce +
/// SHA-256) and external browser OAuth on non-iOS platforms.
///
/// Key guarantees:
/// - **Never** signs out an existing anonymous guest session before launching
///   external browser OAuth, so cancelling browser sign-in preserves guest data.
/// - Uses `_BrowserReturnObserver` with a 2s foreground-return grace window so
///   returning from the browser without a deep link resolves to [AuthCancelled].
class NativeAppleSignInClient implements SocialAuthClient {
  /// Creates a [NativeAppleSignInClient] backed by a [SupabaseClient].
  factory NativeAppleSignInClient({
    required SupabaseClient supabaseClient,
    required AppAuthConfig config,
    TargetPlatform? platform,
    bool? isWeb,
    AppLogger? logger,
  }) {
    return NativeAppleSignInClient.custom(
      config: config,
      platform: platform,
      isWeb: isWeb,
      isAppleAvailable: SignInWithApple.isAvailable,
      generateRawNonce: () => _safeGenerateNonce(supabaseClient),
      acquireNativeCredential: ({required String hashedNonce}) async {
        final credential = await SignInWithApple.getAppleIDCredential(
          scopes: const <AppleIDAuthorizationScopes>[
            AppleIDAuthorizationScopes.email,
            AppleIDAuthorizationScopes.fullName,
          ],
          nonce: hashedNonce,
        );
        return AppleCredentialPayload(
          identityToken: credential.identityToken,
          givenName: credential.givenName,
          familyName: credential.familyName,
        );
      },
      exchangeIdToken:
          ({required String idToken, required String rawNonce}) async {
            final response = await supabaseClient.auth.signInWithIdToken(
              provider: OAuthProvider.apple,
              idToken: idToken,
              nonce: rawNonce,
            );
            final user = response.session?.user ?? response.user;
            if (user == null || user.id.isEmpty) return null;
            return mapSupabaseUserToIdentity(user, fallbackProvider: 'apple');
          },
      persistFullName: (String fullName) async {
        await supabaseClient.auth.updateUser(
          UserAttributes(
            data: <String, dynamic>{'full_name': fullName, 'name': fullName},
          ),
        );
      },
      launchBrowserOAuth: ({String? redirectTo}) {
        return supabaseClient.auth.signInWithOAuth(
          OAuthProvider.apple,
          redirectTo: redirectTo,
          authScreenLaunchMode: LaunchMode.externalApplication,
        );
      },
      browserSessionStream: () =>
          supabaseClient.auth.onAuthStateChange.map((s) {
            final user = s.session?.user;
            if (user == null || user.isAnonymous) return null;
            return mapSupabaseUserToIdentity(user, fallbackProvider: 'apple');
          }),
      logger: logger,
    );
  }

  /// Creates a [NativeAppleSignInClient] with injectable delegates for testing.
  @visibleForTesting
  NativeAppleSignInClient.custom({
    required AppAuthConfig config,
    required AppleAvailabilityDelegate isAppleAvailable,
    required AppleRawNonceGenerator generateRawNonce,
    required AppleCredentialDelegate acquireNativeCredential,
    required AppleTokenExchangeDelegate exchangeIdToken,
    required AppleNamePersistDelegate persistFullName,
    required AppleBrowserLaunchDelegate launchBrowserOAuth,
    required AppleAuthIdentityStreamProvider browserSessionStream,
    TargetPlatform? platform,
    bool? isWeb,
    LifecycleObserverAdd? addLifecycleObserver,
    LifecycleObserverRemove? removeLifecycleObserver,
    AppLogger? logger,
  }) : _config = config,
       _isAppleAvailable = isAppleAvailable,
       _generateRawNonce = generateRawNonce,
       _acquireNativeCredential = acquireNativeCredential,
       _exchangeIdToken = exchangeIdToken,
       _persistFullName = persistFullName,
       _launchBrowserOAuth = launchBrowserOAuth,
       _browserSessionStream = browserSessionStream,
       _platform = platform,
       _isWeb = isWeb ?? kIsWeb,
       _addLifecycleObserver =
           addLifecycleObserver ?? _defaultAddLifecycleObserver,
       _removeLifecycleObserver =
           removeLifecycleObserver ?? _defaultRemoveLifecycleObserver,
       _logger = logger;

  final AppAuthConfig _config;
  final AppleAvailabilityDelegate _isAppleAvailable;
  final AppleRawNonceGenerator _generateRawNonce;
  final AppleCredentialDelegate _acquireNativeCredential;
  final AppleTokenExchangeDelegate _exchangeIdToken;
  final AppleNamePersistDelegate _persistFullName;
  final AppleBrowserLaunchDelegate _launchBrowserOAuth;
  final AppleAuthIdentityStreamProvider _browserSessionStream;
  final TargetPlatform? _platform;
  final bool _isWeb;
  final LifecycleObserverAdd _addLifecycleObserver;
  final LifecycleObserverRemove _removeLifecycleObserver;
  final AppLogger? _logger;

  bool get _usesNativeApple =>
      !_isWeb && (_platform ?? defaultTargetPlatform) == TargetPlatform.iOS;

  @override
  SocialAuthProvider get provider => SocialAuthProvider.apple;

  @override
  Future<bool> isSupported() async {
    if (!_usesNativeApple) return true;
    try {
      return await _isAppleAvailable();
    } catch (_) {
      return false;
    }
  }

  @override
  Future<AuthOutcome> signIn() async {
    if (_usesNativeApple) {
      return _signInNative();
    }
    return _signInWithBrowser();
  }

  Future<AuthOutcome> _signInNative() async {
    try {
      if (!await _isAppleAvailable()) {
        return const AuthOutcome.failure(_unsupportedFailure);
      }

      final rawNonce = _generateRawNonce();
      if (rawNonce.isEmpty) {
        return const AuthOutcome.failure(
          AuthFailure(
            kind: AuthFailureKind.configuration,
            code: 'APPLE_NONCE_MISSING',
            message: 'Apple sign-in could not create a secure nonce.',
          ),
        );
      }
      final hashedNonce = sha256.convert(utf8.encode(rawNonce)).toString();
      final credential = await _acquireNativeCredential(
        hashedNonce: hashedNonce,
      );
      final idToken = credential.identityToken;
      if (idToken == null || idToken.isEmpty) {
        return const AuthOutcome.failure(
          AuthFailure(
            kind: AuthFailureKind.configuration,
            code: 'APPLE_ID_TOKEN_MISSING',
            message: 'Apple sign-in did not return an identity token.',
          ),
        );
      }

      final identity = await _exchangeIdToken(
        idToken: idToken,
        rawNonce: rawNonce,
      );
      if (identity == null) {
        return const AuthOutcome.failure(
          AuthFailure(
            kind: AuthFailureKind.unknown,
            code: 'INVALID_AUTH_SESSION',
            message: 'Apple sign-in did not establish a session.',
          ),
        );
      }

      final fullName = <String?>[credential.givenName, credential.familyName]
          .whereType<String>()
          .map((part) => part.trim())
          .where((part) => part.isNotEmpty)
          .join(' ');
      if (fullName.isNotEmpty &&
          (identity.displayName == null || identity.displayName!.isEmpty)) {
        await _persistAppleFullNameBestEffort(fullName);
      }

      _logger?.info('auth.apple', 'Apple native sign-in succeeded');
      return AuthOutcome.authenticated(
        fullName.isNotEmpty &&
                (identity.displayName == null || identity.displayName!.isEmpty)
            ? identity.copyWith(displayName: fullName)
            : identity,
      );
    } on SignInWithAppleAuthorizationException catch (error) {
      final failure = _mapAuthorizationException(error);
      if (failure.kind == AuthFailureKind.cancelled) {
        return const AuthOutcome.cancelled();
      }
      _logger?.warn(
        'auth.apple',
        'Apple native sign-in failed code=${failure.code}',
      );
      return AuthOutcome.failure(failure);
    } on SignInWithAppleNotSupportedException {
      return const AuthOutcome.failure(_unsupportedFailure);
    } on SignInWithAppleException catch (error) {
      _logger?.warn(
        'auth.apple',
        'Apple sign-in exception type=${error.runtimeType}',
      );
      return const AuthOutcome.failure(
        AuthFailure(
          kind: AuthFailureKind.unknown,
          code: 'APPLE_SIGN_IN_FAILED',
          message: 'We could not complete Apple sign-in. Please try again.',
        ),
      );
    } on MissingPluginException {
      return const AuthOutcome.failure(_unsupportedFailure);
    } on PlatformException catch (error) {
      final failure = mapAuthException(error);
      if (failure.kind == AuthFailureKind.cancelled) {
        return const AuthOutcome.cancelled();
      }
      _logger?.warn('auth.apple', 'Apple platform error code=${failure.code}');
      return AuthOutcome.failure(failure);
    } on AuthFailure catch (failure) {
      return AuthOutcome.failure(failure);
    } catch (error, stackTrace) {
      final failure = mapAuthException(error);
      _logger?.warn(
        'auth.apple',
        'Apple native sign-in error code=${failure.code}',
        error: error,
        stackTrace: stackTrace,
      );
      return AuthOutcome.failure(failure);
    }
  }

  Future<AuthOutcome> _signInWithBrowser() async {
    // Deliberately preserve any existing anonymous guest session before
    // opening the external browser so abandoning OAuth never discards guest data.
    try {
      final launched = await _launchBrowserOAuth(
        redirectTo: _config.browserOAuthRedirectUri,
      );
      if (!launched) {
        _logger?.info('auth.apple', 'Apple browser OAuth did not launch');
        return const AuthOutcome.cancelled();
      }

      final identity = await _awaitBrowserSession();
      if (identity == null || identity.isAnonymous) {
        _logger?.info('auth.apple', 'Apple browser OAuth cancelled/timed out');
        return const AuthOutcome.cancelled();
      }

      _logger?.info('auth.apple', 'Apple browser sign-in succeeded');
      return AuthOutcome.authenticated(identity);
    } catch (error, stackTrace) {
      final failure = mapAuthException(error);
      _logger?.warn(
        'auth.apple',
        'Apple browser sign-in error code=${failure.code}',
        error: error,
        stackTrace: stackTrace,
      );
      return AuthOutcome.failure(failure);
    }
  }

  Future<AuthIdentity?> _awaitBrowserSession() async {
    final completer = Completer<AuthIdentity?>();
    final observer = _BrowserReturnObserver(
      returnGrace: _config.browserReturnGrace,
      onAbandoned: () {
        if (!completer.isCompleted) completer.complete(null);
      },
    );

    final subscription = _browserSessionStream().listen(
      (identity) {
        if (identity == null || identity.isAnonymous) return;
        if (!completer.isCompleted) completer.complete(identity);
      },
      onError: (Object error, StackTrace stackTrace) {
        if (!completer.isCompleted) {
          completer.completeError(error, stackTrace);
        }
      },
    );

    _addLifecycleObserver(observer);
    try {
      return await completer.future.timeout(
        _config.browserOAuthTimeout,
        onTimeout: () => null,
      );
    } finally {
      observer.dispose();
      _removeLifecycleObserver(observer);
      await subscription.cancel();
    }
  }

  Future<void> _persistAppleFullNameBestEffort(String fullName) async {
    try {
      await _persistFullName(fullName);
    } catch (error) {
      _logger?.warn(
        'auth.apple',
        'Persist Apple full name skipped errorType=${error.runtimeType}',
      );
    }
  }

  @override
  Future<void> signOut() async {
    // Apple provides no client-side session signOut API.
  }

  static String _safeGenerateNonce(SupabaseClient client) {
    try {
      final nonce = client.auth.generateRawNonce();
      if (nonce.isNotEmpty) return nonce;
    } catch (_) {}
    const charset =
        '0123456789ABCDEFGHIJKLMNOPQRSTUVXYZabcdefghijklmnopqrstuvwxyz-._';
    final random = Random.secure();
    return List<String>.generate(
      32,
      (_) => charset[random.nextInt(charset.length)],
    ).join();
  }

  static void _defaultAddLifecycleObserver(WidgetsBindingObserver observer) {
    WidgetsBinding.instance.addObserver(observer);
  }

  static void _defaultRemoveLifecycleObserver(WidgetsBindingObserver observer) {
    WidgetsBinding.instance.removeObserver(observer);
  }

  static AuthFailure _mapAuthorizationException(
    SignInWithAppleAuthorizationException error,
  ) {
    return switch (error.code) {
      AuthorizationErrorCode.canceled => const AuthFailure(
        kind: AuthFailureKind.cancelled,
        code: 'APPLE_SIGN_IN_CANCELLED',
        message: 'Apple sign-in was cancelled.',
      ),
      AuthorizationErrorCode.notHandled ||
      AuthorizationErrorCode.notInteractive => _unsupportedFailure,
      AuthorizationErrorCode.invalidResponse => const AuthFailure(
        kind: AuthFailureKind.configuration,
        code: 'APPLE_SIGN_IN_INVALID_RESPONSE',
        message: 'Apple sign-in returned an invalid response.',
      ),
      _ => const AuthFailure(
        kind: AuthFailureKind.unknown,
        code: 'APPLE_SIGN_IN_FAILED',
        message: 'We could not complete Apple sign-in. Please try again.',
      ),
    };
  }

  static const _unsupportedFailure = AuthFailure(
    kind: AuthFailureKind.unsupported,
    code: 'APPLE_SIGN_IN_UNSUPPORTED',
    message: 'Apple sign-in is not available on this device.',
  );
}

/// Detects the user leaving for the external browser and returning without a
/// completed deep-link session, allowing a [returnGrace] window before
/// reporting abandonment.
class _BrowserReturnObserver extends WidgetsBindingObserver {
  _BrowserReturnObserver({
    required this.returnGrace,
    required this.onAbandoned,
  });

  final Duration returnGrace;
  final VoidCallback onAbandoned;
  bool _leftApp = false;
  bool _disposed = false;
  Timer? _graceTimer;

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (_disposed) return;
    switch (state) {
      case AppLifecycleState.paused:
      case AppLifecycleState.hidden:
        _leftApp = true;
        _graceTimer?.cancel();
        _graceTimer = null;
      case AppLifecycleState.resumed:
        if (!_leftApp) return;
        _graceTimer?.cancel();
        _graceTimer = Timer(returnGrace, () {
          if (!_disposed) onAbandoned();
        });
      case AppLifecycleState.inactive:
      case AppLifecycleState.detached:
        return;
    }
  }

  void dispose() {
    _disposed = true;
    _graceTimer?.cancel();
    _graceTimer = null;
  }
}
