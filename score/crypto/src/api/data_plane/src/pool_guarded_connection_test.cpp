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

#include "score/crypto/src/api/data_plane/src/buffer_shm_transcoder.hpp"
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
#include <optional>
#include <utility>

namespace score::crypto
{
namespace
{

namespace proto = ::score::crypto::daemon::control_plane::protocol;
using DataShm = ::score::crypto::daemon::common::DataShm;
using ShmDirection = ::score::crypto::daemon::common::ShmDirection;
using SendResult = score::crypto::Expected<proto::ControlResponse, CryptoErrorCode>;

constexpr std::uint64_t kPoolNodeId{0x51U};
constexpr std::uint64_t kBulkNodeId{0x99U};
constexpr std::size_t kSlotSize{64U};
constexpr proto::OperationIdentifier kOperation{17U, 3U};
constexpr std::chrono::milliseconds kTimeout{100};

/// Connection standing in for the transport: like ClientSession it takes over the request's in-flight
/// resources and keeps them for as long as the test says the daemon is still executing the request.
class RetainingConnection final : public api::control_plane::IConnection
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
        return 0x1234U;
    }

    /// Simulates the daemon finishing the request: the transport drops its resources.
    void FinishRequest() noexcept
    {
        retained_resources.reset();
    }

    std::size_t send_count{0U};
    SendResult result{score::crypto::make_unexpected(CryptoErrorCode::kOperationResponseTimedOut)};
    std::shared_ptr<const void> retained_resources{};
    /// False: behave like a transport that fails before it takes the resources over (e.g. connection not ready).
    bool takes_over_resources{true};
    /// Whether the last request carried in-flight resources when it reached the transport.
    bool last_request_had_resources{false};

  private:
    SendResult Send(proto::ControlRequest& request)
    {
        ++send_count;
        last_request_had_resources = (request.in_flight_resources != nullptr);
        if (takes_over_resources)
        {
            retained_resources = std::move(request.in_flight_resources);
        }
        return result;
    }
};

class PoolGuardedConnectionTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        auto pool = PoolAllocator::Create(
            ShmCreateResult{kPoolNodeId, std::make_unique<test::HeapMemory>(2U * kSlotSize)}, kSlotSize);
        ASSERT_TRUE(pool.has_value());
        m_pool = std::move(pool).value();
        m_transcoder = std::make_unique<BufferShmTranscoder>(m_pool, std::make_shared<ShmRegionRegistry>(kSlotSize));
        m_transport = std::make_shared<RetainingConnection>();
        m_connection = std::make_unique<PoolGuardedConnection>(m_transport, m_pool);
        m_input.fill(0xA5U);
    }

    TranscoderSpan AcquirePoolSlot()
    {
        auto tspan = m_transcoder->Acquire(m_input);
        EXPECT_TRUE(tspan.has_value());
        EXPECT_EQ(tspan->kind(), TranscoderSpan::Kind::kPool);
        return std::move(tspan).value();
    }

    proto::ControlRequest BuildRequest(proto::OperationRequestBuilder& builder)
    {
        auto operations = builder.build();
        EXPECT_TRUE(operations.has_value());
        proto::ControlRequest request{};
        request.data_node_id = 1U;
        request.operations = std::move(operations).value();
        return request;
    }

    /// Sends one request with an input slot, then drops the slot as a context does when SendRequest returns.
    /// @return The offset of the slot the request used.
    std::size_t SendRequestWithPoolSlot()
    {
        proto::OperationRequestBuilder builder;
        builder.operation(kOperation);
        auto tspan = AcquirePoolSlot();
        m_transcoder->AppendInputBuffer(builder, tspan);
        auto request = BuildRequest(builder);
        const auto result = m_connection->SendRequest(request, kTimeout);
        EXPECT_FALSE(result.has_value());
        EXPECT_EQ(request.in_flight_resources, nullptr) << "The decorator must not keep its own reference";
        return tspan.obj_node_offset().offset;
    }

    std::shared_ptr<PoolAllocator> m_pool;
    std::unique_ptr<BufferShmTranscoder> m_transcoder;
    std::shared_ptr<RetainingConnection> m_transport;
    std::unique_ptr<PoolGuardedConnection> m_connection;
    std::array<std::uint8_t, kSlotSize> m_input{};
};

TEST_F(PoolGuardedConnectionTest, SlotOfUnfinishedRequestIsNotReusedUntilTransportReleasesIt)
{
    const std::size_t first_offset = SendRequestWithPoolSlot();

    EXPECT_NE(m_transport->retained_resources, nullptr) << "The request carried no hold on its pool slot";
    EXPECT_EQ(m_pool->GetQuarantinedChunkCount(), 1U);
    auto second = AcquirePoolSlot();
    EXPECT_NE(second.obj_node_offset().offset, first_offset) << "The slot of an unfinished request was reused";

    m_transport->FinishRequest();

    EXPECT_EQ(m_pool->GetQuarantinedChunkCount(), 0U);
    auto third = AcquirePoolSlot();
    EXPECT_EQ(third.obj_node_offset().offset, first_offset);
}

TEST_F(PoolGuardedConnectionTest, HoldsNotTakenOverByTheTransportAreReleasedOnReturn)
{
    m_transport->takes_over_resources = false;
    proto::OperationRequestBuilder builder;
    builder.operation(kOperation);
    std::optional<TranscoderSpan> tspan{AcquirePoolSlot()};
    const std::size_t offset = tspan->obj_node_offset().offset;
    m_transcoder->AppendInputBuffer(builder, tspan.value());
    auto request = BuildRequest(builder);

    static_cast<void>(m_connection->SendRequest(request, kTimeout));

    EXPECT_TRUE(m_transport->last_request_had_resources);
    EXPECT_EQ(request.in_flight_resources, nullptr) << "The caller's request still holds the pool slot";
    tspan.reset();
    EXPECT_EQ(m_pool->GetQuarantinedChunkCount(), 0U);
    auto reused = AcquirePoolSlot();
    EXPECT_EQ(reused.obj_node_offset().offset, offset);
}

TEST_F(PoolGuardedConnectionTest, SlotIsFreedWhenTransportIsDoneBeforeTheCallerReleasesIt)
{
    proto::OperationRequestBuilder builder;
    builder.operation(kOperation);
    std::optional<TranscoderSpan> tspan{AcquirePoolSlot()};
    m_transcoder->AppendInputBuffer(builder, tspan.value());
    auto request = BuildRequest(builder);
    static_cast<void>(m_connection->SendRequest(request));
    m_transport->FinishRequest();

    // Still owned by the caller: not allocatable.
    const std::size_t offset = tspan->obj_node_offset().offset;
    auto other = AcquirePoolSlot();
    EXPECT_NE(other.obj_node_offset().offset, offset);
    EXPECT_FALSE(m_transcoder->Acquire(m_input).has_value());

    tspan.reset();
    EXPECT_EQ(m_pool->GetQuarantinedChunkCount(), 0U);
    auto reused = AcquirePoolSlot();
    EXPECT_EQ(reused.obj_node_offset().offset, offset);
}

TEST_F(PoolGuardedConnectionTest, HoldsEveryPoolSlotOfARequest)
{
    proto::OperationRequestBuilder builder;
    builder.operation(kOperation);
    {
        auto input = AcquirePoolSlot();
        auto output = m_transcoder->Acquire(m_input, /*is_output=*/true);
        ASSERT_TRUE(output.has_value());
        m_transcoder->AppendInputBuffer(builder, input);
        m_transcoder->AppendOutputBuffer(builder, output.value());
        auto request = BuildRequest(builder);
        static_cast<void>(m_connection->SendRequest(request, kTimeout));
    }

    EXPECT_EQ(m_pool->GetQuarantinedChunkCount(), 2U);
    EXPECT_FALSE(m_transcoder->Acquire(m_input).has_value());

    m_transport->FinishRequest();

    EXPECT_EQ(m_pool->GetQuarantinedChunkCount(), 0U);
}

TEST_F(PoolGuardedConnectionTest, RequestsWithoutPoolSlotsCarryNoResources)
{
    proto::OperationRequestBuilder builder;
    builder.operation(kOperation)
        .with_in_val_uint64(42U)
        .with_shm(kBulkNodeId, 0U, kSlotSize, ShmDirection::InOut);  // Caller-owned bulk region.
    auto request = BuildRequest(builder);

    static_cast<void>(m_connection->SendRequest(request, kTimeout));

    EXPECT_EQ(m_transport->send_count, 1U);
    EXPECT_EQ(m_transport->retained_resources, nullptr);
}

TEST_F(PoolGuardedConnectionTest, RequestReferencingAnUnallocatedPoolSlotIsNotSent)
{
    proto::OperationRequestBuilder builder;
    builder.operation(kOperation).with_shm(kPoolNodeId, kSlotSize, kSlotSize, ShmDirection::In);
    auto request = BuildRequest(builder);

    const auto result = m_connection->SendRequest(request, kTimeout);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), CryptoErrorCode::kInternalError);
    EXPECT_EQ(m_transport->send_count, 0U);
}

TEST_F(PoolGuardedConnectionTest, ForwardsResponseAndConnectionNodeId)
{
    m_transport->result = proto::ControlResponse{7U, {}};
    auto request = proto::ControlRequest{};

    const auto result = m_connection->SendRequest(request);

    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->request_id, 7U);
    EXPECT_EQ(m_connection->GetConnectionNodeId(), 0x1234U);
}

TEST_F(PoolGuardedConnectionTest, AllocatorDestroyedBeforeTransportReleasesHold)
{
    static_cast<void>(SendRequestWithPoolSlot());
    m_connection.reset();
    m_transcoder.reset();
    m_pool.reset();

    m_transport->FinishRequest();  // Must not touch the destroyed allocator.
    EXPECT_EQ(m_transport->retained_resources, nullptr);
}

}  // namespace
}  // namespace score::crypto
