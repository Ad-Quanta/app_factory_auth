import 'package:flutter/foundation.dart';

import 'auth_failure.dart';

/// Outcome status of an account deletion request.
enum DeleteAccountStatus {
  /// The backend explicitly deleted the account in this request.
  deleted,

  /// The account was already absent (e.g., HTTP 404 or post-timeout probe).
  alreadyDeleted,

  /// Deletion failed and the account may still exist.
  failed,
}

/// Structured result returned by [AccountDeletionGateway.deleteAccount].
@immutable
class DeleteAccountResult {
  /// Creates a [DeleteAccountStatus.deleted] result.
  const DeleteAccountResult.deleted()
    : status = DeleteAccountStatus.deleted,
      errorCode = null,
      failureKind = null;

  /// Creates a [DeleteAccountStatus.alreadyDeleted] result.
  const DeleteAccountResult.alreadyDeleted()
    : status = DeleteAccountStatus.alreadyDeleted,
      errorCode = null,
      failureKind = null;

  /// Creates a [DeleteAccountStatus.failed] result.
  const DeleteAccountResult.failed({
    this.errorCode = 'UNKNOWN',
    this.failureKind = AuthFailureKind.unknown,
  }) : status = DeleteAccountStatus.failed;

  final DeleteAccountStatus status;
  final String? errorCode;
  final AuthFailureKind? failureKind;

  /// Whether the caller should treat the account as deleted and proceed with
  /// `signOut(revokeRemote: false)`.
  bool get isSuccess =>
      status == DeleteAccountStatus.deleted ||
      status == DeleteAccountStatus.alreadyDeleted;

  @override
  bool operator ==(Object other) {
    if (identical(this, other)) return true;
    return other is DeleteAccountResult &&
        other.status == status &&
        other.errorCode == errorCode &&
        other.failureKind == failureKind;
  }

  @override
  int get hashCode => Object.hash(status, errorCode, failureKind);

  @override
  String toString() =>
      'DeleteAccountResult(status: ${status.name}, errorCode: $errorCode, '
      'failureKind: ${failureKind?.name})';
}
