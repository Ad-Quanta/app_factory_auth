import 'package:flutter/foundation.dart';

/// Tracks an email address awaiting OTP verification without holding any
/// plaintext password in memory.
@immutable
class PendingEmailVerification {
  /// Creates a [PendingEmailVerification].
  const PendingEmailVerification({
    required this.email,
    required this.expiresAt,
  });

  /// Convenience factory computing [expiresAt] from `ttl`.
  factory PendingEmailVerification.forTtl({
    required String email,
    Duration ttl = const Duration(minutes: 30),
    DateTime? now,
  }) {
    final current = now ?? DateTime.now();
    return PendingEmailVerification(
      email: email.trim(),
      expiresAt: current.add(ttl),
    );
  }

  /// Target email address awaiting verification.
  final String email;

  /// Expiration timestamp after which the pending flow should restart.
  final DateTime expiresAt;

  /// Whether this pending verification has expired relative to [now].
  bool isExpired([DateTime? now]) {
    final current = now ?? DateTime.now();
    return !current.isBefore(expiresAt);
  }

  /// Remaining duration until expiration, clamped to [Duration.zero].
  Duration remaining([DateTime? now]) {
    final current = now ?? DateTime.now();
    final diff = expiresAt.difference(current);
    return diff.isNegative ? Duration.zero : diff;
  }

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is PendingEmailVerification &&
        other.email == email &&
        other.expiresAt == expiresAt;
  }

  @override
  int get hashCode => Object.hash(email, expiresAt);

  @override
  String toString() =>
      'PendingEmailVerification(expiresAt: ${expiresAt.toIso8601String()})';
}
