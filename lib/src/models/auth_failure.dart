import 'package:flutter/foundation.dart';

/// Semantic classification of authentication and account-deletion failures.
enum AuthFailureKind {
  cancelled,
  invalidCredentials,
  emailNotConfirmed,
  accountExists,
  weakPassword,
  rateLimited,
  network,
  timeout,
  unauthorized,
  forbidden,
  configuration,
  unsupported,
  emailLinkExpired,
  emailLinkMismatch,
  unknown,
}

/// Stable, UI-agnostic authentication failure.
@immutable
class AuthFailure implements Exception {
  /// Creates an authentication failure.
  const AuthFailure({
    required this.kind,
    required this.code,
    required this.message,
    this.statusCode,
  });

  /// Semantic category used for flow decisions and localized UI mapping.
  final AuthFailureKind kind;

  /// Stable machine-readable error code (never localized UI prose).
  final String code;

  /// Safe, non-PII diagnostic summary for developer logs or fallback messages.
  final String message;

  /// Optional HTTP status code associated with the failure.
  final int? statusCode;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is AuthFailure &&
        other.kind == kind &&
        other.code == code &&
        other.message == message &&
        other.statusCode == statusCode;
  }

  @override
  int get hashCode => Object.hash(kind, code, message, statusCode);

  @override
  String toString() =>
      'AuthFailure(kind: ${kind.name}, code: $code, statusCode: $statusCode)';
}
