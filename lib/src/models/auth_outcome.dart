import 'package:flutter/foundation.dart';

import 'auth_failure.dart';
import 'auth_identity.dart';
import 'pending_email_verification.dart';

/// Result of an interactive authentication operation.
@immutable
sealed class AuthOutcome {
  const AuthOutcome();

  /// Sign-in or verification completed with an active [identity].
  const factory AuthOutcome.authenticated(
    AuthIdentity identity, {
    String? warning,
  }) = AuthAuthenticated;

  /// Account creation or sign-in requires email OTP / link verification.
  const factory AuthOutcome.emailVerificationRequired(
    String email, {
    PendingEmailVerification? pending,
  }) = AuthEmailVerificationRequired;

  /// User cancelled the authentication prompt or browser flow.
  const factory AuthOutcome.cancelled() = AuthCancelled;

  /// Authentication failed with a structured [failure].
  const factory AuthOutcome.failure(AuthFailure failure) = AuthFailedOutcome;
}

/// Authentication succeeded.
@immutable
final class AuthAuthenticated extends AuthOutcome {
  /// Creates an [AuthAuthenticated] outcome.
  const AuthAuthenticated(this.identity, {this.warning});

  /// Authenticated user identity.
  final AuthIdentity identity;

  /// Optional non-fatal warning message/code.
  final String? warning;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is AuthAuthenticated &&
        other.identity == identity &&
        other.warning == warning;
  }

  @override
  int get hashCode => Object.hash(identity, warning);
}

/// Email verification is required before a formal session can be granted.
@immutable
final class AuthEmailVerificationRequired extends AuthOutcome {
  /// Creates an [AuthEmailVerificationRequired] outcome.
  const AuthEmailVerificationRequired(this.email, {this.pending});

  /// Normalized email address awaiting verification.
  final String email;

  /// Optional metadata describing the pending verification window.
  final PendingEmailVerification? pending;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is AuthEmailVerificationRequired &&
        other.email == email &&
        other.pending == pending;
  }

  @override
  int get hashCode => Object.hash(email, pending);
}

/// User cancelled the authentication flow.
@immutable
final class AuthCancelled extends AuthOutcome {
  /// Creates an [AuthCancelled] outcome.
  const AuthCancelled();

  @override
  bool operator ==(Object other) => other is AuthCancelled;

  @override
  int get hashCode => runtimeType.hashCode;
}

/// Authentication failed with a semantic [AuthFailure].
@immutable
final class AuthFailedOutcome extends AuthOutcome {
  /// Creates an [AuthFailedOutcome].
  const AuthFailedOutcome(this.failure);

  /// Structured authentication failure.
  final AuthFailure failure;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is AuthFailedOutcome && other.failure == failure;
  }

  @override
  int get hashCode => failure.hashCode;
}
