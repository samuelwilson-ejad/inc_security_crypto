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

#include <gtest/gtest.h>

#include <chrono>
#include <cstddef>
#include <memory>
#include <utility>
#include <vector>

namespace score::crypto::ipc::message_passing
{
namespace
{

namespace protocol = daemon::control_plane::protocol;

/// Stand-in for in-flight resources (e.g. pool slot holds); the test observes their lifetime.
struct InFlightResources
{
    std::shared_ptr<const void> resources{std::make_shared<int>(0)};
    std::weak_ptr<const void> observer{resources};

    bool released() const noexcept
    {
        return observer.expired();
    }
};

protocol::ControlResponse MakeResponse(const protocol::RequestId request_id)
{
    return protocol::ControlResponse{request_id, {}};
}

score::crypto::Expected<protocol::ControlResponse, score::crypto::CryptoErrorCode> TimeOut(
    PendingCallRegistry& registry,
    const PendingCallRegistry::RegisteredPendingCall& call)
{
    return registry.WaitForCallResponse(call.first, call.second, std::chrono::steady_clock::now());
}

TEST(PendingCallRegistryInFlightTest, CompletedCallReleasesItsResources)
{
    PendingCallRegistry registry;
    InFlightResources tracker;
    auto call = registry.BeginCall(std::move(tracker.resources));
    ASSERT_TRUE(call.has_value());

    registry.CompleteCall(call->first, MakeResponse(call->first));
    const auto result = registry.WaitForCallResponse(call->first, call->second, std::chrono::steady_clock::now());
    call->second.reset();

    EXPECT_TRUE(result.has_value());
    EXPECT_TRUE(tracker.released());
    EXPECT_EQ(registry.AbandonedCallCount(), 0U);
}

TEST(PendingCallRegistryInFlightTest, CompletedCallReleasesResourcesBeforeTheWaiterWakes)
{
    PendingCallRegistry registry;
    InFlightResources tracker;
    auto call = registry.BeginCall(std::move(tracker.resources));
    ASSERT_TRUE(call.has_value());

    registry.CompleteCall(call->first, MakeResponse(call->first));

    // The waiter still holds its handle: the resources must not depend on when it drops it.
    EXPECT_TRUE(tracker.released());
    EXPECT_TRUE(registry.WaitForCallResponse(call->first, call->second, std::chrono::steady_clock::now()).has_value());
}

TEST(PendingCallRegistryInFlightTest, TimedOutCallKeepsResourcesUntilLateResponse)
{
    PendingCallRegistry registry;
    InFlightResources tracker;
    auto call = registry.BeginCall(std::move(tracker.resources));
    ASSERT_TRUE(call.has_value());
    const auto request_id = call->first;

    const auto result = TimeOut(registry, call.value());
    call->second.reset();  // Caller gives up.

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), score::crypto::CryptoErrorCode::kOperationResponseTimedOut);
    EXPECT_FALSE(tracker.released()) << "Resources released while the daemon may still execute the request";
    EXPECT_EQ(registry.AbandonedCallCount(), 1U);

    registry.CompleteCall(request_id, MakeResponse(request_id));

    EXPECT_TRUE(tracker.released());
    EXPECT_EQ(registry.AbandonedCallCount(), 0U);
}

TEST(PendingCallRegistryInFlightTest, TimedOutCallWithoutResourcesIsForgotten)
{
    PendingCallRegistry registry;
    auto call = registry.BeginCall();
    ASSERT_TRUE(call.has_value());

    const auto result = TimeOut(registry, call.value());

    EXPECT_FALSE(result.has_value());
    EXPECT_EQ(registry.AbandonedCallCount(), 0U);
}

TEST(PendingCallRegistryInFlightTest, TransportFailureKeepsResourcesOfSentCalls)
{
    InFlightResources tracker;
    {
        PendingCallRegistry registry;
        auto call = registry.BeginCall(std::move(tracker.resources));
        ASSERT_TRUE(call.has_value());

        registry.FailAllPendingCalls(score::crypto::CryptoErrorCode::kConnectionFailed);
        const auto result = registry.WaitForCallResponse(call->first, call->second, std::chrono::steady_clock::now());
        call->second.reset();

        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), score::crypto::CryptoErrorCode::kConnectionFailed);
        EXPECT_FALSE(tracker.released()) << "The request may have reached the daemon before the transport failed";
        EXPECT_EQ(registry.AbandonedCallCount(), 1U);
    }
    EXPECT_TRUE(tracker.released()) << "Destroying the registry must release retained resources";
}

TEST(PendingCallRegistryInFlightTest, UnsentCallReleasesItsResources)
{
    PendingCallRegistry registry;
    InFlightResources tracker;
    auto call = registry.BeginCall(std::move(tracker.resources));
    ASSERT_TRUE(call.has_value());

    registry.FailCall(call->first, call->second, score::crypto::CryptoErrorCode::kConnectionFailed);

    EXPECT_TRUE(tracker.released()) << "Released only when the caller drops its handle";
    EXPECT_EQ(registry.AbandonedCallCount(), 0U);
}

TEST(PendingCallRegistryInFlightTest, UnsentCallReleasesResourcesAlsoAfterTransportFailure)
{
    PendingCallRegistry registry;
    InFlightResources tracker;
    auto call = registry.BeginCall(std::move(tracker.resources));
    ASSERT_TRUE(call.has_value());

    // The transport stops between registration and the (then failing) send.
    registry.FailAllPendingCalls(score::crypto::CryptoErrorCode::kConnectionFailed);
    registry.FailCall(call->first, call->second, score::crypto::CryptoErrorCode::kConnectionFailed);

    EXPECT_TRUE(tracker.released());
    EXPECT_EQ(registry.AbandonedCallCount(), 0U);
}

// Only the late response's own call is touched. (That an abandoned call's request ID is not handed out again
// while it is abandoned cannot be shown here: the 32-bit request counter would have to wrap.)
TEST(PendingCallRegistryInFlightTest, LateResponseOfAbandonedCallLeavesOtherCallsPending)
{
    PendingCallRegistry registry;
    InFlightResources tracker;
    auto abandoned = registry.BeginCall(std::move(tracker.resources));
    ASSERT_TRUE(abandoned.has_value());
    const auto abandoned_id = abandoned->first;
    static_cast<void>(TimeOut(registry, abandoned.value()));
    auto next = registry.BeginCall();
    ASSERT_TRUE(next.has_value());
    ASSERT_NE(next->first, abandoned_id);

    registry.CompleteCall(abandoned_id, MakeResponse(abandoned_id));
    const auto next_result = TimeOut(registry, next.value());

    EXPECT_TRUE(tracker.released());
    EXPECT_FALSE(next_result.has_value()) << "The late response completed a different call";
}

TEST(PendingCallRegistryInFlightTest, AbandonedCallsDoNotCountTowardsTheCallLimit)
{
    constexpr auto kLimit = static_cast<std::size_t>(ipc::kMaxOutstandingOperationsPerConnection);
    PendingCallRegistry registry;
    InFlightResources tracker;
    auto abandoned = registry.BeginCall(std::move(tracker.resources));
    ASSERT_TRUE(abandoned.has_value());
    static_cast<void>(TimeOut(registry, abandoned.value()));
    ASSERT_EQ(registry.AbandonedCallCount(), 1U);

    std::vector<PendingCallRegistry::RegisteredPendingCall> pending{};
    for (std::size_t index = 0U; index < kLimit; ++index)
    {
        auto call = registry.BeginCall();
        ASSERT_TRUE(call.has_value()) << "Call " << index << " rejected while one call is abandoned";
        pending.push_back(std::move(call).value());
    }

    const auto over_limit = registry.BeginCall();
    ASSERT_FALSE(over_limit.has_value());
    EXPECT_EQ(over_limit.error(), score::crypto::CryptoErrorCode::kProviderBusy);
}

TEST(PendingCallRegistryInFlightTest, MoreAbandonedCallsThanTheCallLimitKeepTheirResources)
{
    constexpr auto kCalls = static_cast<std::size_t>(ipc::kMaxOutstandingOperationsPerConnection) * 3U;
    PendingCallRegistry registry;
    std::vector<InFlightResources> trackers(kCalls);
    std::vector<protocol::RequestId> abandoned_ids{};
    for (auto& tracker : trackers)
    {
        auto call = registry.BeginCall(std::move(tracker.resources));
        ASSERT_TRUE(call.has_value());
        static_cast<void>(TimeOut(registry, call.value()));
        abandoned_ids.push_back(call->first);
    }
    ASSERT_EQ(registry.AbandonedCallCount(), kCalls);
    for (const auto& tracker : trackers)
    {
        EXPECT_FALSE(tracker.released());
    }

    for (const auto request_id : abandoned_ids)
    {
        registry.CompleteCall(request_id, MakeResponse(request_id));
    }

    EXPECT_EQ(registry.AbandonedCallCount(), 0U);
    for (const auto& tracker : trackers)
    {
        EXPECT_TRUE(tracker.released());
    }
}

}  // namespace
}  // namespace score::crypto::ipc::message_passing
