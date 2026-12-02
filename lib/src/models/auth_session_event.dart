import 'package:flutter/foundation.dart';

import 'auth_identity.dart';

/// Session lifecycle events emitted by [AuthGateway] for one-way consumption
/// by the host application's `SessionCoordinator`.
@immutable
sealed class AuthSessionEvent {
  const AuthSessionEvent();

  /// Existing verified formal session was restored on startup.
  const factory AuthSessionEvent.restored(AuthIdentity identity) =
      AuthSessionRestored;

  /// Formal user signed in (optionally upgrading from a guest session whose
  /// JWT is captured in [guestAccessToken] for backend claim workflows).
  const factory AuthSessionEvent.signedIn(
    AuthIdentity identity, {
    String? guestAccessToken,
  }) = AuthSessionSignedIn;

  /// Active formal account switched directly from [previous] to [next]
  /// (e.g., via an external deep link).
  const factory AuthSessionEvent.accountSwitched({
    required AuthIdentity previous,
    required AuthIdentity next,
  }) = AuthAccountSwitched;

  /// Active formal session (or guest session) signed out.
  const factory AuthSessionEvent.signedOut({String? previousUserId}) =
      AuthSessionSignedOut;

  /// Anonymous guest session is ready.
  const factory AuthSessionEvent.guestReady(AuthIdentity guest) =
      AuthGuestReady;

  /// Password recovery session was established and awaits password update.
  const factory AuthSessionEvent.passwordRecovery(AuthIdentity identity) =
      AuthPasswordRecovery;
}

/// Existing verified session restored.
@immutable
final class AuthSessionRestored extends AuthSessionEvent {
  /// Creates an [AuthSessionRestored] event.
  const AuthSessionRestored(this.identity);

  final AuthIdentity identity;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is AuthSessionRestored && other.identity == identity;
  }

  @override
  int get hashCode => identity.hashCode;
}

/// Formal user signed in.
@immutable
final class AuthSessionSignedIn extends AuthSessionEvent {
  /// Creates an [AuthSessionSignedIn] event.
  const AuthSessionSignedIn(this.identity, {this.guestAccessToken});

  final AuthIdentity identity;

  /// Guest JWT captured immediately prior to sign-in, when transitioning from
  /// an anonymous guest session.
  final String? guestAccessToken;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is AuthSessionSignedIn &&
        other.identity == identity &&
        other.guestAccessToken == guestAccessToken;
  }

  @override
  int get hashCode => Object.hash(identity, guestAccessToken);

  @override
  String toString() =>
      'AuthSessionSignedIn(userId: ${identity.userId}, '
      'hasGuestToken: ${guestAccessToken != null && guestAccessToken!.isNotEmpty})';
}

/// Active formal account changed directly from [previous] to [next].
@immutable
final class AuthAccountSwitched extends AuthSessionEvent {
  /// Creates an [AuthAccountSwitched] event.
  const AuthAccountSwitched({required this.previous, required this.next});

  final AuthIdentity previous;
  final AuthIdentity next;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is AuthAccountSwitched &&
        other.previous == previous &&
        other.next == next;
  }

  @override
  int get hashCode => Object.hash(previous, next);
}

/// Session signed out.
@immutable
final class AuthSessionSignedOut extends AuthSessionEvent {
  /// Creates an [AuthSessionSignedOut] event.
  const AuthSessionSignedOut({this.previousUserId});

  final String? previousUserId;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is AuthSessionSignedOut &&
        other.previousUserId == previousUserId;
  }

  @override
  int get hashCode => previousUserId.hashCode;
}

/// Anonymous guest session became active.
@immutable
final class AuthGuestReady extends AuthSessionEvent {
  /// Creates an [AuthGuestReady] event.
  const AuthGuestReady(this.guest);

  final AuthIdentity guest;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is AuthGuestReady && other.guest == guest;
  }

  @override
  int get hashCode => guest.hashCode;
}

/// Password recovery session became active.
@immutable
final class AuthPasswordRecovery extends AuthSessionEvent {
  /// Creates an [AuthPasswordRecovery] event.
  const AuthPasswordRecovery(this.identity);

  final AuthIdentity identity;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is AuthPasswordRecovery && other.identity == identity;
  }

  @override
  int get hashCode => identity.hashCode;
}
