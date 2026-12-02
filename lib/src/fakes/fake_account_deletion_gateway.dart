import '../contracts/account_deletion_gateway.dart';
import '../models/delete_account_result.dart';

/// Programmable in-memory fake for [AccountDeletionGateway].
class FakeAccountDeletionGateway implements AccountDeletionGateway {
  /// Creates a [FakeAccountDeletionGateway].
  FakeAccountDeletionGateway({
    this.nextResult = const DeleteAccountResult.deleted(),
    this.nextError,
  });

  DeleteAccountResult nextResult;
  Object? nextError;
  int deleteAccountCalls = 0;

  @override
  Future<DeleteAccountResult> deleteAccount() async {
    deleteAccountCalls++;
    if (nextError != null) throw nextError!;
    return nextResult;
  }
}
