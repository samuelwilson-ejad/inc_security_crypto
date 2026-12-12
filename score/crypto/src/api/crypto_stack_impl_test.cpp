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

#include "score/crypto/src/api/crypto_stack_impl.hpp"

#include "score/crypto/config/hash_context_config.hpp"
#include "score/crypto/contexts/i_hash_context.hpp"
#include "score/crypto/crypto_stack_factory.hpp"
#include "score/crypto/src/api/control_plane/i_connection.hpp"
#include "score/crypto/src/api/data_plane/src/data_plane_test_doubles.hpp"
#include "score/crypto/src/api/data_plane/src/pool_allocator.hpp"
#include "score/crypto/src/api/data_plane/src/shm_region_registry.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/control_plane/control_protocol.h"

#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <utility>
#include <variant>
#include <vector>

namespace score::crypto
{
namespace
{

namespace proto = ::score::crypto::daemon::control_plane::protocol;
using DataShm = ::score::crypto::daemon::common::DataShm;
using SendResult = score::crypto::Expected<proto::ControlResponse, CryptoErrorCode>;

constexpr std::uint64_t kPoolNodeId{0x51U};
constexpr std::size_t kSlotSize{64U};
constexpr std::uint64_t kContextId{77U};

bool CarriesData(const proto::ControlRequest& request)
{
    for (const auto& operation : request.operations)
    {
        for (const auto& parameter : operation.parameters)
        {
            if (std::holds_alternative<DataShm>(parameter))
            {
                return true;
            }
        }
    }
    return false;
}

/// Stands in for the transport and the daemon: requests without data succeed at once (context creation and
/// closing); requests with data time out on the client while the daemon keeps executing them. Like ClientSession,
/// it keeps the in-flight resources of those requests until the test lets the daemon finish them.
class SlowDaemonConnection final : public api::control_plane::IConnection
{
  public:
    SendResult SendRequest(proto::ControlRequest& request) override
    {
        return Send(request);
    }

    SendResult SendRequest(proto::ControlRequest& request, std::chrono::milliseconds /*timeout*/) override
    {
        return Send(request);
    }

    proto::DataNodeId GetConnectionNodeId() const override
    {
        return 1U;
    }

    void FinishRequests() noexcept
    {
        running_requests.clear();
    }

    std::vector<std::shared_ptr<const void>> running_requests{};

  private:
    SendResult Send(proto::ControlRequest& request)
    {
        if (CarriesData(request))
        {
            running_requests.push_back(std::move(request.in_flight_resources));
            return score::crypto::make_unexpected(CryptoErrorCode::kOperationResponseTimedOut);
        }
        proto::ControlResponse response{};
        for (const auto& operation : request.operations)
        {
            response.operations.push_back(
                proto::SingleOperationResponse{operation.operationId, proto::OPERATION_RESULT_SUCCESS, {kContextId}});
        }
        return response;
    }
};

TEST(CryptoStackImplTest, PoolSlotOfTimedOutContextCallStaysReservedUntilTheDaemonFinishes)
{
    auto pool =
        PoolAllocator::Create(ShmCreateResult{kPoolNodeId, std::make_unique<test::HeapMemory>(kSlotSize)}, kSlotSize);
    ASSERT_TRUE(pool.has_value());
    const std::shared_ptr<PoolAllocator> pool_allocator = std::move(pool).value();
    const auto daemon = std::make_shared<SlowDaemonConnection>();
    CryptoStackImpl stack{
        CryptoStackConfig{}, daemon, nullptr, pool_allocator, std::make_shared<ShmRegionRegistry>(kSlotSize)};

    auto context = stack.CreateCryptoContext();
    ASSERT_TRUE(context.has_value());
    HashContextConfig config{};
    config.SetAlgorithm("SHA256");
    auto hash = context.value()->CreateHashContext(config);
    ASSERT_TRUE(hash.has_value());

    std::array<std::uint8_t, 48U> data{};  // Larger than the in-band limit: sent through a pool slot.
    const auto result = hash.value()->Update(data);

    ASSERT_FALSE(result.has_value());
    ASSERT_EQ(daemon->running_requests.size(), 1U);
    EXPECT_NE(daemon->running_requests.front(), nullptr) << "The stack sent the request without a hold on its slot";
    EXPECT_EQ(pool_allocator->GetQuarantinedChunkCount(), 1U)
        << "The slot of a request the daemon still executes was returned to the pool";

    daemon->FinishRequests();

    EXPECT_EQ(pool_allocator->GetQuarantinedChunkCount(), 0U);
}

}  // namespace
}  // namespace score::crypto
