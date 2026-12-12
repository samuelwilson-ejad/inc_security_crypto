/********************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Apache License Version 2.0 which is available at
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 ********************************************************************************/

#include "score/crypto/src/api/data_plane/src/pool_guarded_connection.hpp"

#include "score/crypto/src/daemon/common/types.hpp"

#include "score/mw/log/logging.h"

#include <cstdint>
#include <new>
#include <utility>
#include <variant>
#include <vector>

namespace score
{

namespace crypto
{

namespace
{
namespace proto = ::score::crypto::daemon::control_plane::protocol;
using DataShm = ::score::crypto::daemon::common::DataShm;
using InFlightResources = std::shared_ptr<const void>;
}  // namespace

PoolGuardedConnection::PoolGuardedConnection(std::shared_ptr<score::crypto::api::control_plane::IConnection> connection,
                                             std::weak_ptr<IPoolAllocator> pool_allocator) noexcept
    : m_connection(std::move(connection)), m_pool_allocator(std::move(pool_allocator))
{
}

template <typename SendFunction>
Expected<proto::ControlResponse, score::crypto::CryptoErrorCode> PoolGuardedConnection::SendGuarded(
    proto::ControlRequest& request,
    SendFunction&& send) const
{
    const auto hold_result = AttachPoolSlotHolds(request);
    if (!hold_result.has_value())
    {
        return score::crypto::make_unexpected(hold_result.error());
    }
    auto response = std::forward<SendFunction>(send)(request);
    // The transport keeps its own reference for as long as the daemon may use the slots; a transport that did
    // not take the holds over must not leave them with the caller's request object.
    request.in_flight_resources.reset();
    return response;
}

Expected<proto::ControlResponse, score::crypto::CryptoErrorCode> PoolGuardedConnection::SendRequest(
    proto::ControlRequest& request)
{
    return SendGuarded(request, [this](proto::ControlRequest& guarded_request) {
        return m_connection->SendRequest(guarded_request);
    });
}

Expected<proto::ControlResponse, score::crypto::CryptoErrorCode> PoolGuardedConnection::SendRequest(
    proto::ControlRequest& request,
    const std::chrono::milliseconds timeout)
{
    return SendGuarded(request, [this, timeout](proto::ControlRequest& guarded_request) {
        return m_connection->SendRequest(guarded_request, timeout);
    });
}

proto::DataNodeId PoolGuardedConnection::GetConnectionNodeId() const
{
    return m_connection->GetConnectionNodeId();
}

Expected<std::monostate, score::crypto::CryptoErrorCode> PoolGuardedConnection::AttachPoolSlotHolds(
    proto::ControlRequest& request) const
{
    const auto pool = m_pool_allocator.lock();
    if (pool == nullptr)
    {
        return std::monostate{};
    }
    const std::uint64_t pool_node_id = pool->GetNodeId();
    if (pool_node_id == 0U)
    {
        return std::monostate{};
    }

    try
    {
        std::vector<InFlightResources> holds{};
        for (const auto& operation : request.operations)
        {
            for (const auto& parameter : operation.parameters)
            {
                const auto* const shm = std::get_if<DataShm>(&parameter);
                if ((shm == nullptr) || (shm->node_id != pool_node_id) || (shm->size == 0U))
                {
                    continue;
                }
                auto hold = pool->Hold(shm->offset, shm->size);
                if (!hold.has_value())
                {
                    // Hold() has logged the reason.
                    return score::crypto::make_unexpected((hold.error() == AllocationError::kOutOfMemory)
                                                              ? CryptoErrorCode::kAllocationFailed
                                                              : CryptoErrorCode::kInternalError);
                }
                holds.push_back(std::move(hold).value());
            }
        }
        if (holds.empty())
        {
            return std::monostate{};
        }
        if (request.in_flight_resources != nullptr)
        {
            holds.push_back(std::move(request.in_flight_resources));
        }
        if (holds.size() == 1U)
        {
            request.in_flight_resources = std::move(holds.front());
        }
        else
        {
            request.in_flight_resources = std::make_shared<const std::vector<InFlightResources>>(std::move(holds));
        }
    }
    catch (const std::bad_alloc&)
    {
        score::mw::log::LogError() << "[PoolGuardedConnection] ERROR: Allocation failed while holding pool slots";
        return score::crypto::make_unexpected(CryptoErrorCode::kAllocationFailed);
    }
    return std::monostate{};
}

}  // namespace crypto

}  // namespace score
