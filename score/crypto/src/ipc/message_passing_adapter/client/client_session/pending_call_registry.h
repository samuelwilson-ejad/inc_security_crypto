/********************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Apache License 2.0 which is available at
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 ********************************************************************************/

#ifndef SCORE_CRYPTO_IPC_PENDING_CALL_REGISTRY_H
#define SCORE_CRYPTO_IPC_PENDING_CALL_REGISTRY_H

#include "score/crypto/src/common/types.hpp"
#include "score/crypto/src/daemon/control_plane/control_protocol.h"

#include <score/unordered_map.hpp>

#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <utility>

namespace score::crypto::ipc::message_passing
{

class PendingCall;
/// Shared handle that keeps a pending call alive while a caller waits for it.
using PendingCallHandle = std::shared_ptr<PendingCall>;

/**
 * @brief
 * Registers client calls and correlates terminal responses by request ID.
 * Owns the pending-call map for a client session and propagates transport failures to all calls.
 *
 * A call that carries in-flight resources (see ControlRequest::in_flight_resources) and stops being waited for
 * while the daemon may still execute it (client-side timeout, transport failure after the request was sent) is
 * kept as an abandoned call. Its resources are released when the daemon's late terminal response arrives, or
 * when the registry is destroyed. Their request IDs stay reserved until then, so a late response never completes
 * another call. Abandoned calls do not count towards the per-connection call limit: the connection is shared by
 * every crypto stack of the process, and a late response that never arrives would otherwise reduce that shared
 * limit for the lifetime of the connection.
 */
class PendingCallRegistry final
{
  public:
    /// @brief Creates an empty registry for outstanding client calls.
    PendingCallRegistry();

    using RegisteredPendingCall = std::pair<daemon::control_plane::protocol::RequestId, PendingCallHandle>;

    /// @brief Creates and registers a pending call with a unique request ID.
    /// @param in_flight_resources Resources to keep alive until the daemon is known to be done with the call.
    /// @return The request ID and call handle, or an error if registration fails or capacity is full.
    score::crypto::Expected<RegisteredPendingCall, score::crypto::CryptoErrorCode> BeginCall(
        std::shared_ptr<const void> in_flight_resources = nullptr) noexcept;

    /// @brief Completes the pending call identified by the response request ID.
    /// @details Releases the call's in-flight resources before the waiter is woken. A late response for an
    /// abandoned call releases that call's in-flight resources.
    /// @param request_id ID of the call to complete.
    /// @param response Terminal response to deliver to the waiting caller.
    void CompleteCall(daemon::control_plane::protocol::RequestId request_id,
                      daemon::control_plane::protocol::ControlResponse response) noexcept;

    /// @brief Fails and forgets a call whose request was not delivered to the daemon.
    /// @details Releases the call's in-flight resources, also if a transport failure already marked it abandoned.
    /// @param request_id ID of the call to fail.
    /// @param expected_call Handle expected to be registered for that ID.
    /// @param error Error to deliver to the waiting caller.
    void FailCall(daemon::control_plane::protocol::RequestId request_id,
                  const PendingCallHandle& expected_call,
                  score::crypto::CryptoErrorCode error) noexcept;
    /// @brief Waits for a call's terminal result until the specified deadline.
    /// @details On timeout the call is failed and, if it carries in-flight resources, kept as abandoned.
    /// @param request_id ID of the pending call.
    /// @param call Handle of the pending call.
    /// @param deadline Latest time to wait for a response.
    /// @return The response, or the call's failure or timeout error.
    score::crypto::Expected<daemon::control_plane::protocol::ControlResponse, score::crypto::CryptoErrorCode>
    WaitForCallResponse(daemon::control_plane::protocol::RequestId request_id,
                        const PendingCallHandle& call,
                        std::chrono::steady_clock::time_point deadline) noexcept;
    /// @brief Fails and removes every currently registered call.
    /// @details The requests may already have reached the daemon: calls with in-flight resources are kept as
    /// abandoned.
    /// @param error Error delivered to each waiting caller.
    void FailAllPendingCalls(score::crypto::CryptoErrorCode error) noexcept;

    /// @brief Returns the number of abandoned calls whose in-flight resources are still retained.
    std::size_t AbandonedCallCount() const noexcept;

  private:
    using CallMap = std::unordered_map<daemon::control_plane::protocol::RequestId, PendingCallHandle>;

    /// @brief Generates an unused non-zero request ID while the registry lock is held.
    /// @param lock Lock protecting the pending-call map and counter.
    /// @return An unused request ID, or an error if one cannot be generated.
    score::crypto::Expected<daemon::control_plane::protocol::RequestId, score::crypto::CryptoErrorCode>
    GenerateRequestId(const std::lock_guard<std::mutex>& lock);

    /// @brief Fails a call that is no longer waited for while the daemon may still execute it.
    /// @param request_id ID of the call to abandon.
    /// @param expected_call Handle expected to be registered for that ID.
    /// @param error Error to deliver to the waiting caller.
    void AbandonCall(daemon::control_plane::protocol::RequestId request_id,
                     const PendingCallHandle& expected_call,
                     score::crypto::CryptoErrorCode error) noexcept;

    /// @brief Removes a failed pending call, keeping it as abandoned if it carries in-flight resources.
    /// @param lock Lock protecting the call maps.
    /// @param iterator Entry of m_pending_calls to retire.
    void RetirePendingCall(const std::lock_guard<std::mutex>& lock, CallMap::iterator iterator) noexcept;

    mutable std::mutex m_pending_calls_mutex{};
    CallMap m_pending_calls{};
    /// Calls the daemon may still execute, kept until their terminal response arrives.
    /// BeginCall reserves room here for every registered call, so retiring a call never allocates.
    CallMap m_abandoned_calls{};
    std::uint32_t m_next_request_counter{1U};
};

}  // namespace score::crypto::ipc::message_passing

#endif  // SCORE_CRYPTO_IPC_PENDING_CALL_REGISTRY_H
