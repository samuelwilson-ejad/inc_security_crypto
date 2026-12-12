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

#ifndef SCORE_CRYPTO_API_DATA_PLANE_SRC_POOL_GUARDED_CONNECTION_HPP
#define SCORE_CRYPTO_API_DATA_PLANE_SRC_POOL_GUARDED_CONNECTION_HPP

/// @file pool_guarded_connection.hpp
/// @brief INTERNAL header — not part of the public crypto API.

#include "score/crypto/src/api/control_plane/i_connection.hpp"
#include "score/crypto/src/api/data_plane/i_pool_allocator.hpp"

#include <chrono>
#include <memory>
#include <variant>

namespace score
{

namespace crypto
{

/// @brief IConnection decorator that keeps the pool SHM slots of a request reserved while the daemon may use them.
///
/// Contexts release a pool slot (TranscoderSpan destructor) as soon as SendRequest() returns, also when it
/// returns because of a timeout or a transport failure while the daemon may still be executing the request.
/// Before forwarding a request, this decorator takes a hold (IPoolAllocator::Hold()) on every pool slot the
/// request references through a DataShm parameter and hands the holds to the transport in
/// ControlRequest::in_flight_resources. The transport keeps them until the daemon is known to be done with the
/// request, so a slot released earlier stays quarantined and cannot be handed to another request meanwhile.
///
/// One instance wraps the connection of each CryptoStack, so every context and object of the stack is covered.
/// DataShm parameters of other regions (bulk SHM, owned by the caller) are forwarded unchanged.
class PoolGuardedConnection final : public score::crypto::api::control_plane::IConnection
{
  public:
    /// @param connection      Connection that sends the requests.
    /// @param pool_allocator  Pool whose slots are protected. Not kept alive by this decorator.
    PoolGuardedConnection(std::shared_ptr<score::crypto::api::control_plane::IConnection> connection,
                          std::weak_ptr<IPoolAllocator> pool_allocator) noexcept;

    ~PoolGuardedConnection() override = default;

    PoolGuardedConnection(const PoolGuardedConnection&) = delete;
    PoolGuardedConnection& operator=(const PoolGuardedConnection&) = delete;
    PoolGuardedConnection(PoolGuardedConnection&&) = delete;
    PoolGuardedConnection& operator=(PoolGuardedConnection&&) = delete;

    /// @copydoc IConnection::SendRequest(daemon::control_plane::protocol::ControlRequest&)
    Expected<daemon::control_plane::protocol::ControlResponse, score::crypto::CryptoErrorCode> SendRequest(
        daemon::control_plane::protocol::ControlRequest& request) override;

    /// @copydoc IConnection::SendRequest(daemon::control_plane::protocol::ControlRequest&, std::chrono::milliseconds)
    Expected<daemon::control_plane::protocol::ControlResponse, score::crypto::CryptoErrorCode> SendRequest(
        daemon::control_plane::protocol::ControlRequest& request,
        std::chrono::milliseconds timeout) override;

    /// @copydoc IConnection::GetConnectionNodeId
    daemon::control_plane::protocol::DataNodeId GetConnectionNodeId() const override;

  private:
    /// @brief Holds every pool slot @p request references and stores the holds in request.in_flight_resources.
    /// @return Success, or the error to return instead of sending a request whose slots cannot be protected.
    Expected<std::monostate, score::crypto::CryptoErrorCode> AttachPoolSlotHolds(
        daemon::control_plane::protocol::ControlRequest& request) const;

    /// @brief Attaches the holds, sends @p request with @p send and drops this decorator's reference to the holds.
    template <typename SendFunction>
    Expected<daemon::control_plane::protocol::ControlResponse, score::crypto::CryptoErrorCode> SendGuarded(
        daemon::control_plane::protocol::ControlRequest& request,
        SendFunction&& send) const;

    std::shared_ptr<score::crypto::api::control_plane::IConnection> m_connection;
    std::weak_ptr<IPoolAllocator> m_pool_allocator;
};

}  // namespace crypto

}  // namespace score

#endif  // SCORE_CRYPTO_API_DATA_PLANE_SRC_POOL_GUARDED_CONNECTION_HPP
