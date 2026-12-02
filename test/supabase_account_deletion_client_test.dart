import 'dart:async';

import 'package:app_factory_auth/app_factory_auth.dart';
import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('mapDeleteAccountHttpStatus', () {
    test(
      'maps 2xx/404 as success and all 5xx (500/502/503/504) to SERVICE_UNAVAILABLE',
      () {
        expect(
          mapDeleteAccountHttpStatus(200).status,
          DeleteAccountStatus.deleted,
        );
        expect(
          mapDeleteAccountHttpStatus(204).status,
          DeleteAccountStatus.deleted,
        );
        expect(
          mapDeleteAccountHttpStatus(404).status,
          DeleteAccountStatus.alreadyDeleted,
        );
        for (final code in <int>[500, 502, 503, 504]) {
          final mapped = mapDeleteAccountHttpStatus(code);
          expect(mapped.isSuccess, isFalse);
          expect(mapped.errorCode, 'SERVICE_UNAVAILABLE');
          expect(mapped.failureKind, AuthFailureKind.network);
        }
        expect(
          mapDeleteAccountHttpStatus(401).failureKind,
          AuthFailureKind.unauthorized,
        );
        expect(
          mapDeleteAccountHttpStatus(403).failureKind,
          AuthFailureKind.forbidden,
        );
      },
    );
  });

  group('SupabaseAccountDeletionClient', () {
    test(
      '401 triggers forceRefresh and retries with refreshed token',
      () async {
        final usedTokens = <String>[];
        var forceRefreshCalls = 0;

        final client = SupabaseAccountDeletionClient.custom(
          tokenProvider: ({bool forceRefresh = false}) async {
            if (forceRefresh) {
              forceRefreshCalls++;
              return 'fresh-token';
            }
            return 'stale-token';
          },
          invokeDelete: (String token, Duration _) async {
            usedTokens.add(token);
            if (token == 'stale-token') {
              return mapDeleteAccountHttpStatus(401);
            }
            return mapDeleteAccountHttpStatus(200);
          },
          probeUserExists: (_) async => true,
          reconcileDelay: Duration.zero,
          logger: FakeAppLogger(),
        );

        final result = await client.deleteAccount();
        expect(result.status, DeleteAccountStatus.deleted);
        expect(forceRefreshCalls, 1);
        expect(usedTokens, <String>['stale-token', 'fresh-token']);
      },
    );

    test(
      '401 with failed refresh probes getUser and reports alreadyDeleted if user is gone',
      () async {
        final client = SupabaseAccountDeletionClient.custom(
          tokenProvider: ({bool forceRefresh = false}) async =>
              forceRefresh ? null : 'stale-token',
          invokeDelete: (String _, Duration _) async =>
              mapDeleteAccountHttpStatus(401),
          probeUserExists: (_) async => false,
          reconcileDelay: Duration.zero,
        );

        final result = await client.deleteAccount();
        expect(result.status, DeleteAccountStatus.alreadyDeleted);
        expect(result.isSuccess, isTrue);
      },
    );

    test(
      '502/503/504 and timeouts trigger delayed reconciliation + getUser probe',
      () async {
        for (final statusCode in <int>[500, 502, 503, 504]) {
          var attempts = 0;
          var probed = false;
          final client = SupabaseAccountDeletionClient.custom(
            tokenProvider: ({bool forceRefresh = false}) async => 'jwt',
            invokeDelete: (String _, Duration _) async {
              attempts++;
              return mapDeleteAccountHttpStatus(statusCode);
            },
            probeUserExists: (_) async {
              probed = true;
              return false;
            },
            reconcileDelay: Duration.zero,
          );

          final result = await client.deleteAccount();
          expect(attempts, 2, reason: 'HTTP $statusCode should trigger retry');
          expect(probed, isTrue);
          expect(result.status, DeleteAccountStatus.alreadyDeleted);
        }

        // Timeout first, then retry succeeds with 200 -> alreadyDeleted.
        var timeoutAttempts = 0;
        final timeoutClient = SupabaseAccountDeletionClient.custom(
          tokenProvider: ({bool forceRefresh = false}) async => 'jwt',
          invokeDelete: (String _, Duration _) async {
            timeoutAttempts++;
            if (timeoutAttempts == 1) {
              throw TimeoutException('delete timed out');
            }
            return mapDeleteAccountHttpStatus(200);
          },
          probeUserExists: (_) async => true,
          reconcileDelay: Duration.zero,
        );

        final timeoutResult = await timeoutClient.deleteAccount();
        expect(timeoutAttempts, 2);
        expect(timeoutResult.isSuccess, isTrue);
      },
    );

    test(
      'returns failed without retry on 403 forbidden or when probe shows user remains',
      () async {
        var forbiddenCalls = 0;
        final forbiddenClient = SupabaseAccountDeletionClient.custom(
          tokenProvider: ({bool forceRefresh = false}) async => 'jwt',
          invokeDelete: (String _, Duration _) async {
            forbiddenCalls++;
            return mapDeleteAccountHttpStatus(403);
          },
          probeUserExists: (_) async => true,
          reconcileDelay: Duration.zero,
        );

        final forbiddenResult = await forbiddenClient.deleteAccount();
        expect(forbiddenCalls, 1);
        expect(forbiddenResult.status, DeleteAccountStatus.failed);
        expect(forbiddenResult.failureKind, AuthFailureKind.forbidden);

        final stillExistsClient = SupabaseAccountDeletionClient.custom(
          tokenProvider: ({bool forceRefresh = false}) async => 'jwt',
          invokeDelete: (String _, Duration _) async =>
              mapDeleteAccountHttpStatus(503),
          probeUserExists: (_) async => true,
          reconcileDelay: Duration.zero,
        );

        final failedResult = await stillExistsClient.deleteAccount();
        expect(failedResult.status, DeleteAccountStatus.failed);
        expect(failedResult.errorCode, 'SERVICE_UNAVAILABLE');
      },
    );
  });
}
