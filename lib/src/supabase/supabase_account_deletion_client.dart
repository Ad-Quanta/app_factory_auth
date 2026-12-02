import 'dart:async';

import 'package:app_factory_logging/app_factory_logging.dart';
import 'package:flutter/foundation.dart';
import 'package:supabase_flutter/supabase_flutter.dart';

import '../contracts/account_deletion_gateway.dart';
import '../models/auth_failure.dart';
import '../models/delete_account_result.dart';
import '../utils/auth_error_mapper.dart';

/// Function returning an active access token, optionally forcing a refresh.
typedef AccessTokenProvider = Future<String?> Function({bool forceRefresh});

/// Delegate invoking the backend account-deletion endpoint.
typedef DeleteAccountHttpCall =
    Future<DeleteAccountResult> Function(String accessToken, Duration timeout);

/// Delegate probing whether the auth user still exists on Supabase (`getUser()`).
///
/// Returns `true` if user still exists, `false` if definitively absent, or
/// `null` if inconclusive (e.g. offline).
typedef AuthUserExistenceProbe = Future<bool?> Function(Duration timeout);

/// Maps an HTTP status code from the `delete-account` endpoint into a
/// [DeleteAccountResult].
///
/// Treats all `2xx` and `404` responses as deletion success (`deleted` /
/// `alreadyDeleted`), and maps **all `5xx` codes (500/502/503/504/...)** to
/// `SERVICE_UNAVAILABLE` so reconciliation retries trigger consistently.
DeleteAccountResult mapDeleteAccountHttpStatus(int statusCode) {
  if (statusCode >= 200 && statusCode < 300) {
    return const DeleteAccountResult.deleted();
  }
  if (statusCode == 404) {
    return const DeleteAccountResult.alreadyDeleted();
  }
  if (statusCode == 400) {
    return const DeleteAccountResult.failed(
      errorCode: 'INVALID_REQUEST',
      failureKind: AuthFailureKind.unknown,
    );
  }
  if (statusCode == 401) {
    return const DeleteAccountResult.failed(
      errorCode: 'UNAUTHORIZED',
      failureKind: AuthFailureKind.unauthorized,
    );
  }
  if (statusCode == 403) {
    return const DeleteAccountResult.failed(
      errorCode: 'FORBIDDEN',
      failureKind: AuthFailureKind.forbidden,
    );
  }
  if (statusCode >= 500 && statusCode < 600) {
    return const DeleteAccountResult.failed(
      errorCode: 'SERVICE_UNAVAILABLE',
      failureKind: AuthFailureKind.network,
    );
  }
  return DeleteAccountResult.failed(
    errorCode: 'HTTP_$statusCode',
    failureKind: AuthFailureKind.unknown,
  );
}

/// Account-deletion gateway backed by a Supabase Edge Function (`delete-account`).
///
/// Implements weak-network reconciliation:
/// - 401 -> force-refreshes access token once and retries; if refresh fails,
///   probes `getUser()` to see if the account was already removed.
/// - All `5xx` (500/502/503/504) or request timeout/network error -> waits
///   [reconcileDelay] (default 1s), resends once, and if still inconclusive
///   probes `supabaseClient.auth.getUser()` to confirm whether deletion took
///   effect on the server.
class SupabaseAccountDeletionClient implements AccountDeletionGateway {
  /// Creates a [SupabaseAccountDeletionClient] using [supabaseClient] and
  /// [tokenProvider].
  factory SupabaseAccountDeletionClient({
    required SupabaseClient supabaseClient,
    required AccessTokenProvider tokenProvider,
    String functionName = 'delete-account',
    Duration deleteTimeout = const Duration(seconds: 15),
    Duration reconcileTimeout = const Duration(seconds: 10),
    Duration reconcileDelay = const Duration(seconds: 1),
    AppLogger? logger,
  }) {
    return SupabaseAccountDeletionClient.custom(
      tokenProvider: tokenProvider,
      deleteTimeout: deleteTimeout,
      reconcileTimeout: reconcileTimeout,
      reconcileDelay: reconcileDelay,
      logger: logger,
      invokeDelete: (String accessToken, Duration timeout) async {
        try {
          final response = await supabaseClient.functions
              .invoke(
                functionName,
                headers: <String, String>{
                  'Authorization': 'Bearer $accessToken',
                },
              )
              .timeout(timeout);
          return mapDeleteAccountHttpStatus(response.status);
        } on FunctionException catch (error) {
          return mapDeleteAccountHttpStatus(error.status);
        } on TimeoutException {
          return const DeleteAccountResult.failed(
            errorCode: 'REQUEST_TIMEOUT',
            failureKind: AuthFailureKind.timeout,
          );
        } catch (error) {
          if (isAuthNetworkError(error)) {
            return const DeleteAccountResult.failed(
              errorCode: 'NETWORK_ERROR',
              failureKind: AuthFailureKind.network,
            );
          }
          return const DeleteAccountResult.failed(
            errorCode: 'UNKNOWN',
            failureKind: AuthFailureKind.unknown,
          );
        }
      },
      probeUserExists: (Duration timeout) async {
        try {
          final response = await supabaseClient.auth.getUser().timeout(timeout);
          return response.user != null;
        } catch (error) {
          if (isAuthUserGoneError(error)) {
            return false;
          }
          return null;
        }
      },
    );
  }

  /// Creates a [SupabaseAccountDeletionClient] with injectable transport
  /// delegates for unit testing.
  @visibleForTesting
  SupabaseAccountDeletionClient.custom({
    required AccessTokenProvider tokenProvider,
    required DeleteAccountHttpCall invokeDelete,
    required AuthUserExistenceProbe probeUserExists,
    Duration deleteTimeout = const Duration(seconds: 15),
    Duration reconcileTimeout = const Duration(seconds: 10),
    Duration reconcileDelay = const Duration(seconds: 1),
    AppLogger? logger,
  }) : _tokenProvider = tokenProvider,
       _invokeDelete = invokeDelete,
       _probeUserExists = probeUserExists,
       _deleteTimeout = deleteTimeout,
       _reconcileTimeout = reconcileTimeout,
       _reconcileDelay = reconcileDelay,
       _logger = logger;

  final AccessTokenProvider _tokenProvider;
  final DeleteAccountHttpCall _invokeDelete;
  final AuthUserExistenceProbe _probeUserExists;
  final Duration _deleteTimeout;
  final Duration _reconcileTimeout;
  final Duration _reconcileDelay;
  final AppLogger? _logger;

  @override
  Future<DeleteAccountResult> deleteAccount() async {
    try {
      final initialToken = await _tokenProvider(forceRefresh: false);
      if (initialToken == null || initialToken.isEmpty) {
        final stillExists = await _safeProbeUserExists();
        if (stillExists == false) {
          return const DeleteAccountResult.alreadyDeleted();
        }
        _logger?.warn(
          'auth.delete',
          'Delete account aborted: missing access token',
        );
        return const DeleteAccountResult.failed(
          errorCode: 'UNAUTHORIZED',
          failureKind: AuthFailureKind.unauthorized,
        );
      }

      var result = await _sendDelete(initialToken, timeout: _deleteTimeout);

      // 401: force-refresh token and retry once; if refresh returns null,
      // probe getUser() to confirm whether the account is already deleted.
      if (result.failureKind == AuthFailureKind.unauthorized) {
        final refreshed = await _tokenProvider(forceRefresh: true);
        if (refreshed != null && refreshed.isNotEmpty) {
          result = await _sendDelete(refreshed, timeout: _deleteTimeout);
        } else {
          final stillExists = await _safeProbeUserExists();
          if (stillExists == false) {
            return const DeleteAccountResult.alreadyDeleted();
          }
        }
      }

      if (_shouldReconcile(result)) {
        _logger?.info(
          'auth.delete',
          'Reconciling delete-account code=${result.errorCode}',
        );
        final latestToken =
            await _tokenProvider(forceRefresh: false) ?? initialToken;
        result = await _reconcile(latestToken, priorResult: result);
      }

      if (result.isSuccess) {
        _logger?.info(
          'auth.delete',
          'Account deletion confirmed status=${result.status.name}',
        );
      } else {
        _logger?.warn(
          'auth.delete',
          'Account deletion failed code=${result.errorCode}',
        );
      }
      return result;
    } catch (error, stackTrace) {
      _logger?.error(
        'auth.delete',
        'Unexpected account deletion failure',
        error: error,
        stackTrace: stackTrace,
      );
      if (isAuthNetworkError(error)) {
        return const DeleteAccountResult.failed(
          errorCode: 'NETWORK_ERROR',
          failureKind: AuthFailureKind.network,
        );
      }
      return const DeleteAccountResult.failed(
        errorCode: 'UNKNOWN',
        failureKind: AuthFailureKind.unknown,
      );
    }
  }

  Future<DeleteAccountResult> _sendDelete(
    String accessToken, {
    required Duration timeout,
  }) async {
    try {
      return await _invokeDelete(accessToken, timeout);
    } on TimeoutException {
      return const DeleteAccountResult.failed(
        errorCode: 'REQUEST_TIMEOUT',
        failureKind: AuthFailureKind.timeout,
      );
    } catch (error) {
      if (isAuthNetworkError(error)) {
        return const DeleteAccountResult.failed(
          errorCode: 'NETWORK_ERROR',
          failureKind: AuthFailureKind.network,
        );
      }
      return const DeleteAccountResult.failed(
        errorCode: 'UNKNOWN',
        failureKind: AuthFailureKind.unknown,
      );
    }
  }

  bool _shouldReconcile(DeleteAccountResult result) {
    if (result.isSuccess) return false;
    return result.errorCode == 'SERVICE_UNAVAILABLE' ||
        result.failureKind == AuthFailureKind.network ||
        result.failureKind == AuthFailureKind.timeout;
  }

  Future<DeleteAccountResult> _reconcile(
    String accessToken, {
    required DeleteAccountResult priorResult,
  }) async {
    if (_reconcileDelay > Duration.zero) {
      await Future<void>.delayed(_reconcileDelay);
    }

    final retry = await _sendDelete(accessToken, timeout: _reconcileTimeout);
    if (retry.isSuccess) {
      return retry.status == DeleteAccountStatus.deleted
          ? const DeleteAccountResult.alreadyDeleted()
          : retry;
    }

    if (!_shouldReconcile(retry) &&
        retry.failureKind != AuthFailureKind.unauthorized) {
      return retry;
    }

    final stillExists = await _safeProbeUserExists();
    if (stillExists == false) {
      return const DeleteAccountResult.alreadyDeleted();
    }

    return retry.errorCode != null ? retry : priorResult;
  }

  Future<bool?> _safeProbeUserExists() async {
    try {
      return await _probeUserExists(_reconcileTimeout);
    } catch (error) {
      if (isAuthUserGoneError(error)) return false;
      return null;
    }
  }
}
