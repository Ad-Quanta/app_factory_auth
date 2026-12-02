import 'dart:async';

import 'package:app_factory_logging/app_factory_logging.dart';

/// Pure concurrency primitive providing a serialized operation queue (`_tail`)
/// and a generational lock (`_signOutEpoch`).
///
/// Designed for an application's thin `AuthController` to serialize interactive
/// sign-in/restore/refresh work while allowing `signOut` to advance the epoch
/// immediately without waiting behind a blocked queue.
class AuthOperationQueue {
  /// Creates an [AuthOperationQueue].
  AuthOperationQueue({
    AppLogger? logger,
    void Function(bool isBusy)? onBusyChanged,
  }) : _logger = logger,
       _onBusyChanged = onBusyChanged;

  final AppLogger? _logger;
  final void Function(bool isBusy)? _onBusyChanged;

  Future<void> _tail = Future<void>.value();
  int _pendingCount = 0;
  int _signOutEpoch = 0;

  /// Current sign-out generation epoch. Incremented immediately on sign-out.
  int get signOutEpoch => _signOutEpoch;

  /// Number of operations currently queued or executing on [_tail].
  int get pendingCount => _pendingCount;

  /// Whether at least one queued operation is currently running or waiting.
  bool get isBusy => _pendingCount > 0;

  /// Immediately invalidates any in-flight or queued operations that captured
  /// an earlier epoch, without waiting on the serial queue.
  int advanceSignOutEpoch() {
    _signOutEpoch++;
    _logger?.debug(
      'auth.queue',
      'sign-out epoch advanced epoch=$_signOutEpoch pending=$_pendingCount',
    );
    return _signOutEpoch;
  }

  /// Returns `true` if [epoch] still matches the current [signOutEpoch].
  bool isEpochCurrent(int epoch) => epoch == _signOutEpoch;

  /// Enqueues [work] onto the serial `_tail` queue.
  ///
  /// [work] receives the [signOutEpoch] captured at enqueue time so callers can
  /// check [isEpochCurrent] before committing state. A failure in one queued
  /// operation propagates to its caller without poisoning subsequent queued
  /// operations.
  Future<T> enqueue<T>(
    String operationName,
    Future<T> Function(int scheduledEpoch) work,
  ) {
    final scheduledEpoch = _signOutEpoch;
    final wasBusy = _pendingCount > 0;
    _pendingCount++;
    if (!wasBusy) {
      _onBusyChanged?.call(true);
    }

    final run = _tail.then((_) async {
      final watch = Stopwatch()..start();
      _logOperation(operationName, 'started', scheduledEpoch);
      try {
        final result = await work(scheduledEpoch);
        _logOperation(
          operationName,
          'completed',
          scheduledEpoch,
          durationMs: watch.elapsedMilliseconds,
        );
        return result;
      } catch (error, stackTrace) {
        _logOperation(
          operationName,
          'failed',
          scheduledEpoch,
          durationMs: watch.elapsedMilliseconds,
          error: error,
          stackTrace: stackTrace,
        );
        rethrow;
      } finally {
        _pendingCount--;
        if (_pendingCount == 0) {
          _onBusyChanged?.call(false);
        }
      }
    });

    _tail = run.then<void>((_) {}, onError: (Object _, StackTrace _) {});
    return run;
  }

  /// Enqueues [work] and aborts cleanly (returning `null`) if [advanceSignOutEpoch]
  /// occurred while waiting in the queue.
  Future<T?> enqueueIfCurrent<T>(
    String operationName,
    Future<T?> Function(bool Function() isStillCurrent) work,
  ) {
    return enqueue<T?>(operationName, (scheduledEpoch) async {
      if (!isEpochCurrent(scheduledEpoch)) {
        _logger?.debug(
          'auth.queue',
          'skipped stale operation=$operationName epoch=$scheduledEpoch current=$_signOutEpoch',
        );
        return null;
      }
      return work(() => isEpochCurrent(scheduledEpoch));
    });
  }

  void _logOperation(
    String operationName,
    String status,
    int epoch, {
    int? durationMs,
    Object? error,
    StackTrace? stackTrace,
  }) {
    _logger?.event(
      level: status == 'failed' ? AppLogLevel.warn : AppLogLevel.debug,
      eventName: 'auth.queue.$status',
      tag: 'auth.queue',
      summary: 'Auth queue operation $operationName $status',
      stage: 'auth_queue',
      action: operationName,
      status: status,
      durationMs: durationMs,
      attributes: <String, Object?>{
        'epoch': epoch,
        'currentEpoch': _signOutEpoch,
      },
      error: error,
      stackTrace: stackTrace,
    );
  }
}
