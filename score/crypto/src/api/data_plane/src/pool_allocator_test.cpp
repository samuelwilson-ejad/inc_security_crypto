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

#include "score/crypto/src/api/data_plane/src/pool_allocator.hpp"

#include "score/crypto/src/api/data_plane/src/data_plane_test_doubles.hpp"

#include <gtest/gtest.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace score::crypto
{
namespace
{

constexpr std::uint64_t kPoolNodeId{0x51U};
constexpr std::size_t kChunkSize{64U};

std::shared_ptr<PoolAllocator> MakePool(const std::size_t chunk_count)
{
    auto pool = PoolAllocator::Create(
        ShmCreateResult{kPoolNodeId, std::make_unique<test::HeapMemory>(chunk_count * kChunkSize)}, kChunkSize);
    EXPECT_TRUE(pool.has_value());
    return std::move(pool).value();
}

std::size_t OffsetOf(PoolAllocator& pool, const score::cpp::span<std::uint8_t> slot)
{
    const auto offset = pool.GetOffset(slot);
    EXPECT_TRUE(offset.has_value());
    return offset.value_or(0U);
}

TEST(PoolAllocatorHoldTest, DeallocateWithoutHoldFreesSlotImmediately)
{
    auto pool = MakePool(1U);
    auto slot = pool->Allocate(kChunkSize);
    ASSERT_TRUE(slot.has_value());

    pool->Deallocate(slot.value());

    EXPECT_EQ(pool->GetQuarantinedChunkCount(), 0U);
    EXPECT_TRUE(pool->Allocate(kChunkSize).has_value());
}

TEST(PoolAllocatorHoldTest, HeldSlotIsQuarantinedUntilHoldIsReleased)
{
    auto pool = MakePool(1U);
    auto slot = pool->Allocate(kChunkSize);
    ASSERT_TRUE(slot.has_value());
    auto hold = pool->Hold(OffsetOf(*pool, slot.value()), kChunkSize);
    ASSERT_TRUE(hold.has_value());

    pool->Deallocate(slot.value());

    EXPECT_EQ(pool->GetQuarantinedChunkCount(), 1U);
    const auto while_held = pool->Allocate(kChunkSize);
    ASSERT_FALSE(while_held.has_value()) << "A quarantined slot was handed out again";
    EXPECT_EQ(while_held.error(), AllocationError::kFragmentationError);

    hold.value().reset();

    EXPECT_EQ(pool->GetQuarantinedChunkCount(), 0U);
    auto after_release = pool->Allocate(kChunkSize);
    ASSERT_TRUE(after_release.has_value());
    EXPECT_EQ(OffsetOf(*pool, after_release.value()), 0U);
}

TEST(PoolAllocatorHoldTest, OtherSlotsStayAllocatableWhileOneIsQuarantined)
{
    auto pool = MakePool(2U);
    auto slot = pool->Allocate(kChunkSize);
    ASSERT_TRUE(slot.has_value());
    const auto held_offset = OffsetOf(*pool, slot.value());
    auto hold = pool->Hold(held_offset, kChunkSize);
    ASSERT_TRUE(hold.has_value());
    pool->Deallocate(slot.value());

    auto other = pool->Allocate(kChunkSize);

    ASSERT_TRUE(other.has_value());
    EXPECT_NE(OffsetOf(*pool, other.value()), held_offset);
}

TEST(PoolAllocatorHoldTest, ReleasingHoldBeforeDeallocateKeepsSlotAllocated)
{
    auto pool = MakePool(1U);
    auto slot = pool->Allocate(kChunkSize);
    ASSERT_TRUE(slot.has_value());
    auto hold = pool->Hold(0U, kChunkSize);
    ASSERT_TRUE(hold.has_value());

    hold.value().reset();

    EXPECT_FALSE(pool->Allocate(kChunkSize).has_value()) << "Releasing a hold freed a slot still in use";
    pool->Deallocate(slot.value());
    EXPECT_EQ(pool->GetQuarantinedChunkCount(), 0U);
    EXPECT_TRUE(pool->Allocate(kChunkSize).has_value());
}

TEST(PoolAllocatorHoldTest, SlotIsFreedOnlyAfterItsLastHold)
{
    auto pool = MakePool(1U);
    auto slot = pool->Allocate(kChunkSize);
    ASSERT_TRUE(slot.has_value());
    auto first_hold = pool->Hold(0U, kChunkSize);
    auto second_hold = pool->Hold(0U, kChunkSize);
    ASSERT_TRUE(first_hold.has_value());
    ASSERT_TRUE(second_hold.has_value());
    pool->Deallocate(slot.value());

    first_hold.value().reset();
    EXPECT_EQ(pool->GetQuarantinedChunkCount(), 1U);
    EXPECT_FALSE(pool->Allocate(kChunkSize).has_value());

    second_hold.value().reset();
    EXPECT_EQ(pool->GetQuarantinedChunkCount(), 0U);
    EXPECT_TRUE(pool->Allocate(kChunkSize).has_value());
}

TEST(PoolAllocatorHoldTest, HoldCoversEveryChunkOfAMultiChunkSlot)
{
    constexpr std::size_t kSlotSize{(2U * kChunkSize) + 1U};
    auto pool = MakePool(3U);
    auto slot = pool->Allocate(kSlotSize);
    ASSERT_TRUE(slot.has_value());
    auto hold = pool->Hold(0U, kSlotSize);
    ASSERT_TRUE(hold.has_value());

    pool->Deallocate(slot.value());

    EXPECT_EQ(pool->GetQuarantinedChunkCount(), 3U);
    EXPECT_FALSE(pool->Allocate(kChunkSize).has_value());
    hold.value().reset();
    EXPECT_EQ(pool->GetQuarantinedChunkCount(), 0U);
    EXPECT_TRUE(pool->Allocate(kSlotSize).has_value());
}

TEST(PoolAllocatorHoldTest, HoldRejectsRangesThatAreNotAllocatedSlots)
{
    auto pool = MakePool(2U);
    auto slot = pool->Allocate(kChunkSize);
    ASSERT_TRUE(slot.has_value());

    const auto free_chunk = pool->Hold(kChunkSize, kChunkSize);
    const auto misaligned = pool->Hold(1U, kChunkSize);
    const auto empty = pool->Hold(0U, 0U);
    const auto beyond_pool = pool->Hold(0U, 3U * kChunkSize);
    const auto outside_pool = pool->Hold(2U * kChunkSize, kChunkSize);

    ASSERT_FALSE(free_chunk.has_value());
    EXPECT_EQ(free_chunk.error(), AllocationError::kInvalidArgument);
    EXPECT_FALSE(misaligned.has_value());
    EXPECT_FALSE(empty.has_value());
    EXPECT_FALSE(beyond_pool.has_value());
    EXPECT_FALSE(outside_pool.has_value());

    // A rejected hold leaves nothing behind: the slot is freed immediately.
    pool->Deallocate(slot.value());
    EXPECT_EQ(pool->GetQuarantinedChunkCount(), 0U);
    EXPECT_TRUE(pool->Allocate(2U * kChunkSize).has_value());
}

TEST(PoolAllocatorHoldTest, QuarantinedSlotCannotBeHeldAgain)
{
    auto pool = MakePool(1U);
    auto slot = pool->Allocate(kChunkSize);
    ASSERT_TRUE(slot.has_value());
    auto hold = pool->Hold(0U, kChunkSize);
    ASSERT_TRUE(hold.has_value());
    pool->Deallocate(slot.value());

    EXPECT_FALSE(pool->Hold(0U, kChunkSize).has_value());
}

TEST(PoolAllocatorHoldTest, HoldMayOutliveTheAllocator)
{
    auto pool = MakePool(1U);
    auto slot = pool->Allocate(kChunkSize);
    ASSERT_TRUE(slot.has_value());
    auto hold = pool->Hold(0U, kChunkSize);
    ASSERT_TRUE(hold.has_value());
    pool->Deallocate(slot.value());

    std::weak_ptr<PoolAllocator> weak_pool = pool;
    pool.reset();

    EXPECT_TRUE(weak_pool.expired()) << "A hold must not keep the allocator alive";
    hold.value().reset();  // Must not touch the destroyed allocator.
}

// Releases holds on another thread (as the IPC callback thread does) while this thread allocates. This checks that
// the bookkeeping ends consistent; it does not prove the absence of data races (that needs ThreadSanitizer).
TEST(PoolAllocatorHoldTest, HoldsReleasedOnAnotherThreadReturnEveryChunk)
{
    constexpr std::size_t kChunkCount{4U};
    constexpr std::size_t kIterations{2000U};
    auto pool = MakePool(kChunkCount);

    std::mutex holds_mutex{};
    std::deque<std::shared_ptr<const void>> holds{};
    std::atomic<bool> producer_done{false};

    std::thread releaser([&holds_mutex, &holds, &producer_done] {
        while (true)
        {
            std::shared_ptr<const void> hold{};
            {
                std::lock_guard<std::mutex> lock(holds_mutex);
                if (!holds.empty())
                {
                    hold = std::move(holds.front());
                    holds.pop_front();
                }
                else if (producer_done.load())
                {
                    return;
                }
            }
            hold.reset();
            std::this_thread::yield();
        }
    });

    std::size_t completed{0U};
    for (std::size_t iteration = 0U; iteration < kIterations; ++iteration)
    {
        auto slot = pool->Allocate(kChunkSize);
        if (!slot.has_value())
        {
            std::this_thread::yield();  // Every chunk is quarantined; wait for the releaser.
            continue;
        }
        auto hold = pool->Hold(OffsetOf(*pool, slot.value()), kChunkSize);
        ASSERT_TRUE(hold.has_value());
        pool->Deallocate(slot.value());
        {
            std::lock_guard<std::mutex> lock(holds_mutex);
            holds.push_back(std::move(hold).value());
        }
        ++completed;
    }
    producer_done.store(true);
    releaser.join();

    EXPECT_GT(completed, 0U);
    EXPECT_EQ(pool->GetQuarantinedChunkCount(), 0U);
    EXPECT_TRUE(pool->Allocate(kChunkCount * kChunkSize).has_value()) << "A chunk was lost";
}

}  // namespace
}  // namespace score::crypto
