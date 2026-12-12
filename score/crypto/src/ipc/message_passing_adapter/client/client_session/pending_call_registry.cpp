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

#include "score/crypto/src/ipc/message_passing_adapter/client/client_session/pending_call_registry.h"

#include "score/crypto/src/ipc/message_passing_adapter/client/client_session/pending_call.h"
#include "score/crypto/src/ipc/message_passing_adapter/ipc_config.h"

#include "score/mw/log/logging.h"

#include <sys/types.h>
#include <unistd.h>
#include <iterator>
#include <new>
#include <utility>

namespace score::crypto::ipc::message_passing
{

PendingCallRegistry::PendingCallRegistry()
{
    m_abandoned_calls.reserve(ipc::kMaxOutstandingOperationsPerConnection);
}

score::crypto::Expected<PendingCallRegistry::RegisteredPendingCall, score::crypto::CryptoErrorCode>
PendingCallRegistry::BeginCall(std::shared_ptr<const void> in_flight_resources) noexcept
{
    // On every error path in_flight_resources is still owned by the parameter, so it is released after the
    // registry lock has been dropped.
    std::lock_guard<std::mutex> lock(m_pending_calls_mutex);
    // Abandoned calls do not count: the connection is shared by every crypto stack of the process, and a lost
    // late response would otherwise take a call from that shared budget for good.
    if (m_pending_calls.size() >= ipc::kMaxOutstandingOperationsPerConnection)
    {
        return score::crypto::make_unexpected(score::crypto::CryptoErrorCode::kProviderBusy);
    }

    PendingCallHandle call;
    try
    {
        call = std::make_shared<PendingCall>();
    }
    catch (const std::bad_alloc&)
    {
        score::mw::log::LogError() << "[IPC][MESSAGE_PASSING_CLIENT] Allocation failed while creating pending call";
        return score::crypto::make_unexpected(score::crypto::CryptoErrorCode::kAllocationFailed);
    }
    catch (...)
    {
        score::mw::log::LogError() << "[IPC][MESSAGE_PASSING_CLIENT] Unexpected failure while creating pending call";
        return score::crypto::make_unexpected(score::crypto::CryptoErrorCode::kInternalError);
    }

    const auto request_id_result = GenerateRequestId(lock);
    if (!request_id_result.has_value())
    {
        score::mw::log::LogError() << "[IPC][MESSAGE_PASSING_CLIENT] Failed to generate a unique pending request ID";
        return score::crypto::make_unexpected(request_id_result.error());
    }

    try
    {
        const auto request_id = request_id_result.value();
        // Room for every registered call in m_abandoned_calls, so RetirePendingCall never rehashes (allocates).
        const auto registered_calls = m_pending_calls.size() + m_abandoned_calls.size() + 1U;
        if (static_cast<float>(registered_calls) >
            (static_cast<float>(m_abandoned_calls.bucket_count()) * m_abandoned_calls.max_load_factor()))
        {
            m_abandoned_calls.reserve(registered_calls * 2U);
        }
        const auto inserted = m_pending_calls.emplace(request_id, call).second;
        if (!inserted)
        {
            score::mw::log::LogError() << "[IPC][MESSAGE_PASSING_CLIENT] Duplicate pending request_id=" << request_id;
            return score::crypto::make_unexpected(score::crypto::CryptoErrorCode::kInternalError);
        }
        call->in_flight_resources = std::move(in_flight_resources);
        return RegisteredPendingCall{request_id, std::move(call)};
    }
    catch (const std::bad_alloc&)
    {
        score::mw::log::LogError() << "[IPC][MESSAGE_PASSING_CLIENT] Allocation failed while registering request_id="
                                   << request_id_result.value();
        return score::crypto::make_unexpected(score::crypto::CryptoErrorCode::kAllocationFailed);
    }
    catch (...)
    {
        score::mw::log::LogError() << "[IPC][MESSAGE_PASSING_CLIENT] Unexpected failure while registering request_id="
                                   << request_id_result.value();
        return score::crypto::make_unexpected(score::crypto::CryptoErrorCode::kInternalError);
    }
}

score::crypto::Expected<daemon::control_plane::protocol::RequestId, score::crypto::CryptoErrorCode>
PendingCallRegistry::GenerateRequestId(const std::lock_guard<std::mutex>& lock)
{
    static_cast<void>(lock);
    const auto process_id = static_cast<daemon::control_plane::protocol::RequestId>(::getpid());
    const auto process_prefix = process_id << 32U;
    for (std::uint32_t attempt{0U}; attempt < ipc::kMaxOutstandingOperationsPerConnection; ++attempt)
    {
        const auto sequence = m_next_request_counter++;
        if (m_next_request_counter == 0U)
        {
            m_next_request_counter = 1U;
        }
        const auto request_id = process_prefix | sequence;
        // An abandoned call's ID stays reserved: its late response must not complete a new call.
        if ((request_id != 0U) && (m_pending_calls.find(request_id) == m_pending_calls.end()) &&
            (m_abandoned_calls.find(request_id) == m_abandoned_calls.end()))
        {
            return request_id;
        }
    }
    score::mw::log::LogError() << "[IPC][MESSAGE_PASSING_CLIENT] Exhausted attempts to generate a unique request ID";
    return score::crypto::make_unexpected(score::crypto::CryptoErrorCode::kInternalError);
}

void PendingCallRegistry::CompleteCall(const daemon::control_plane::protocol::RequestId request_id,
                                       daemon::control_plane::protocol::ControlResponse response) noexcept
{
    // Released after the registry lock is dropped: freeing in-flight resources may take other locks.
    std::shared_ptr<const void> released_resources{};
    {
        std::lock_guard<std::mutex> lock(m_pending_calls_mutex);
        const auto iterator = m_pending_calls.find(request_id);
        if (iterator != m_pending_calls.end())
        {
            const PendingCallHandle finished_call = std::move(iterator->second);
            m_pending_calls.erase(iterator);
            // The daemon is done with the request: release its resources before the waiter wakes up, so that a
            // caller that reuses them (e.g. allocates the same pool slot) right after the call finds them free.
            // This takes the resources' own locks under the registry lock; they never take the registry lock.
            finished_call->in_flight_resources.reset();
            static_cast<void>(finished_call->Complete(std::move(response)));
            return;
        }

        const auto abandoned = m_abandoned_calls.find(request_id);
        if (abandoned == m_abandoned_calls.end())
        {
            score::mw::log::LogWarn()
                << "[IPC][MESSAGE_PASSING_CLIENT] Dropped late terminal notification for request_id=" << request_id;
            return;
        }
        // The timed-out caller may still hold the call handle; the resources must not wait for it.
        released_resources = std::move(abandoned->second->in_flight_resources);
        m_abandoned_calls.erase(abandoned);
    }
    released_resources.reset();
    score::mw::log::LogInfo() << "[IPC][MESSAGE_PASSING_CLIENT] Late terminal notification for abandoned request_id="
                              << request_id << " released its in-flight resources";
}

void PendingCallRegistry::FailCall(const daemon::control_plane::protocol::RequestId request_id,
                                   const PendingCallHandle& expected_call,
                                   const score::crypto::CryptoErrorCode error) noexcept
{
    std::lock_guard<std::mutex> lock(m_pending_calls_mutex);
    const auto iterator = m_pending_calls.find(request_id);
    if (iterator == m_pending_calls.end())
    {
        // A transport failure may have abandoned the call before its send failed; it never reached the daemon.
        const auto abandoned = m_abandoned_calls.find(request_id);
        if ((abandoned != m_abandoned_calls.end()) && (abandoned->second == expected_call))
        {
            abandoned->second->in_flight_resources.reset();
            m_abandoned_calls.erase(abandoned);
            return;
        }
        score::mw::log::LogWarn() << "[IPC][MESSAGE_PASSING_CLIENT] Pending call was already removed for request_id="
                                  << request_id;
        return;
    }
    if (iterator->second != expected_call)
    {
        score::mw::log::LogError() << "[IPC][MESSAGE_PASSING_CLIENT] Pending call handle mismatch for request_id="
                                   << request_id;
        return;
    }
    // Not delivered: the daemon never sees the request, so its resources are free again.
    iterator->second->in_flight_resources.reset();
    static_cast<void>(iterator->second->Fail(error));
    m_pending_calls.erase(iterator);
}

void PendingCallRegistry::AbandonCall(const daemon::control_plane::protocol::RequestId request_id,
                                      const PendingCallHandle& expected_call,
                                      const score::crypto::CryptoErrorCode error) noexcept
{
    std::lock_guard<std::mutex> lock(m_pending_calls_mutex);
    const auto iterator = m_pending_calls.find(request_id);
    if (iterator == m_pending_calls.end())
    {
        // Completed or failed concurrently; the caller picks up that result.
        return;
    }
    if (iterator->second != expected_call)
    {
        score::mw::log::LogError() << "[IPC][MESSAGE_PASSING_CLIENT] Pending call handle mismatch for request_id="
                                   << request_id;
        return;
    }
    static_cast<void>(iterator->second->Fail(error));
    RetirePendingCall(lock, iterator);
}

void PendingCallRegistry::RetirePendingCall(const std::lock_guard<std::mutex>& lock,
                                            const CallMap::iterator iterator) noexcept
{
    static_cast<void>(lock);
    auto node = m_pending_calls.extract(iterator);
    if (node.mapped()->in_flight_resources == nullptr)
    {
        return;
    }
    const auto request_id = node.key();
    // Re-inserting the extracted node allocates nothing: BeginCall reserved room for every registered call.
    static_cast<void>(m_abandoned_calls.insert(std::move(node)));
    score::mw::log::LogWarn() << "[IPC][MESSAGE_PASSING_CLIENT] Retaining in-flight resources of request_id="
                              << request_id << " until the daemon reports its completion (" << m_abandoned_calls.size()
                              << " abandoned call(s))";
}

score::crypto::Expected<daemon::control_plane::protocol::ControlResponse, score::crypto::CryptoErrorCode>
PendingCallRegistry::WaitForCallResponse(const daemon::control_plane::protocol::RequestId request_id,
                                         const PendingCallHandle& call,
                                         const std::chrono::steady_clock::time_point deadline) noexcept
{
    if (call == nullptr)
    {
        score::mw::log::LogError() << "[IPC][MESSAGE_PASSING_CLIENT] Cannot wait for a null pending call";
        return score::crypto::make_unexpected(score::crypto::CryptoErrorCode::kInternalError);
    }
    auto result = call->WaitForResponse(deadline);
    if (!result.has_value() && (result.error() == score::crypto::CryptoErrorCode::kOperationResponseTimedOut))
    {
        AbandonCall(request_id, call, score::crypto::CryptoErrorCode::kOperationResponseTimedOut);
        // The call may finished just after we return from WaitForResponse and before we call AbandonCall.
        // A subsequent call to WaitForResponse with zero timeout ensures we get the proper response in that situation.
        result = call->WaitForResponse(std::chrono::steady_clock::now());
        if (!result.has_value() && (result.error() == score::crypto::CryptoErrorCode::kOperationResponseTimedOut))
        {
            score::mw::log::LogWarn() << "[IPC][MESSAGE_PASSING_CLIENT] Timed out waiting for response to request_id="
                                      << request_id;
        }
    }
    return result;
}

void PendingCallRegistry::FailAllPendingCalls(const score::crypto::CryptoErrorCode error) noexcept
{
    std::lock_guard<std::mutex> lock(m_pending_calls_mutex);
    for (auto iterator = m_pending_calls.begin(); iterator != m_pending_calls.end();)
    {
        static_cast<void>(iterator->second->Fail(error));
        const auto next = std::next(iterator);
        RetirePendingCall(lock, iterator);
        iterator = next;
    }
}

std::size_t PendingCallRegistry::AbandonedCallCount() const noexcept
{
    std::lock_guard<std::mutex> lock(m_pending_calls_mutex);
    return m_abandoned_calls.size();
}

}  // namespace score::crypto::ipc::message_passing
