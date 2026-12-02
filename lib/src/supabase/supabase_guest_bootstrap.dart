import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:flutter/foundation.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

import '../models/auth_identity.dart';
import '../utils/auth_error_mapper.dart';

/// Delegate returning the currently active Supabase user without side effects.
typedef CurrentAuthUserReader = User? Function();

/// Delegate performing the Supabase anonymous sign-in RPC.
typedef AnonymousSignInRunner = Future<User?> Function();

/// Single-flight bootstrapper for anonymous Supabase guest sessions.
///
/// Concurrent callers share one in-flight `signInAnonymously()` call so app
/// startup prewarm and immediate user-mode Edge Function invocations never
/// create duplicate anonymous users.
///
/// Formal or unverified non-anonymous sessions are **never** wrapped as a guest
/// identity: if a non-anonymous user is already active, [ensureGuestSession]
/// returns `null`.
class SupabaseGuestBootstrap {
  /// Creates a [SupabaseGuestBootstrap] bound to an initialized [SupabaseClient].
  factory SupabaseGuestBootstrap(SupabaseClient client, {AppLogger? logger}) {
    return SupabaseGuestBootstrap.custom(
      readCurrentUser: () => client.auth.currentUser,
      signInAnonymously: () async {
        final response = await client.auth.signInAnonymously();
        return response.user ?? response.session?.user;
      },
      logger: logger,
    );
  }

  /// Creates a [SupabaseGuestBootstrap] with injectable delegates for testing.
  @visibleForTesting
  SupabaseGuestBootstrap.custom({
    required CurrentAuthUserReader readCurrentUser,
    required AnonymousSignInRunner signInAnonymously,
    AppLogger? logger,
  }) : _readCurrentUser = readCurrentUser,
       _signInAnonymously = signInAnonymously,
       _logger = logger;

  final CurrentAuthUserReader _readCurrentUser;
  final AnonymousSignInRunner _signInAnonymously;
  final AppLogger? _logger;
  Future<AuthIdentity?>? _inFlight;

  /// Ensures an anonymous guest session is active.
  ///
  /// Returns:
  /// - The current [AuthIdentity] if an anonymous session already exists.
  /// - `null` if a non-anonymous user is already present (must not masquerade
  ///   a formal or unverified account as a guest).
  /// - The newly created anonymous [AuthIdentity], or `null` if anonymous
  ///   sign-in failed.
  Future<AuthIdentity?> ensureGuestSession() {
    final current = _readCurrentUser();
    if (current != null) {
      if (current.isAnonymous) {
        return Future<AuthIdentity?>.value(
          mapSupabaseUserToIdentity(current, fallbackProvider: 'anonymous'),
        );
      }
      return Future<AuthIdentity?>.value(null);
    }

    return _inFlight ??= _runSignInAnonymously().whenComplete(() {
      _inFlight = null;
    });
  }

  Future<AuthIdentity?> _runSignInAnonymously() async {
    try {
      final user = await _signInAnonymously();
      if (user == null || !user.isAnonymous) return null;
      _logger?.debug(
        'auth.guest',
        'Anonymous guest session established userId=${user.id}',
      );
      return mapSupabaseUserToIdentity(user, fallbackProvider: 'anonymous');
    } catch (error, stackTrace) {
      final failure = mapAuthException(error);
      _logger?.warn(
        'auth.guest',
        'Anonymous guest session unavailable code=${failure.code}',
        error: error,
        stackTrace: stackTrace,
      );
      return null;
    }
  }
}
