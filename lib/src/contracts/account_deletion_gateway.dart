import '../models/delete_account_result.dart';

/// Gateway responsible for deleting the authenticated user's backend account
/// and verifying deletion under weak-network / retry conditions.
abstract interface class AccountDeletionGateway {
  /// Deletes the current user's account on the backend.
  ///
  /// Upon [DeleteAccountResult.isSuccess], the caller must follow up with
  /// `AuthGateway.signOut(revokeRemote: false)` to clean local state.
  Future<DeleteAccountResult> deleteAccount();
}
