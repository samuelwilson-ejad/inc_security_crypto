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

#include "score/crypto/src/api/data_plane/i_read_write_memory_factory.hpp"
#include "score/crypto/src/api/data_plane/src/allocation_error.hpp"
#include "score/crypto/src/common/types.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <iterator>
#include <limits>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <utility>

#include "score/mw/log/logging.h"

namespace score
{

namespace crypto
{

score::crypto::Expected<std::shared_ptr<PoolAllocator>, AllocationError> PoolAllocator::Create(ShmCreateResult pool,
                                                                                               std::size_t slot_size)
{
    if (slot_size == 0)
    {
        score::mw::log::LogError() << "[PoolAllocator] ERROR: Create called with slot_size = 0";
        return score::crypto::make_unexpected(AllocationError::kInvalidArgument);
    }

    if (!pool.memory)
    {
        score::mw::log::LogError() << "[PoolAllocator] ERROR: Create called with null pool memory";
        return score::crypto::make_unexpected(AllocationError::kPoolNotInitialized);
    }

    const std::size_t pool_size = pool.memory->size();
    if (pool_size == 0)
    {
        score::mw::log::LogError() << "[PoolAllocator] ERROR: Create called with zero-sized pool";
        return score::crypto::make_unexpected(AllocationError::kInvalidArgument);
    }

    if (pool_size < slot_size)
    {
        score::mw::log::LogError() << "[PoolAllocator] ERROR: Pool size (" << pool_size << ") smaller than slot size ("
                                   << slot_size << ")";
        return score::crypto::make_unexpected(AllocationError::kInvalidArgument);
    }

    return std::make_shared<PoolAllocator>(ConstructorTag{}, std::move(pool), slot_size);
}

class PoolAllocator::SectorHold final
{
  public:
    SectorHold(std::shared_ptr<SectorState> state, const SectorRange sectors) noexcept
        : m_state{std::move(state)}, m_sectors{sectors}
    {
    }

    ~SectorHold() noexcept
    {
        if (m_armed)
        {
            PoolAllocator::ReleaseHold(*m_state, m_sectors);
        }
    }

    /// @brief Called once the sectors have been marked as held; only an armed hold releases them.
    void Arm() noexcept
    {
        m_armed = true;
    }

    SectorHold(const SectorHold&) = delete;
    SectorHold& operator=(const SectorHold&) = delete;
    SectorHold(SectorHold&&) = delete;
    SectorHold& operator=(SectorHold&&) = delete;

  private:
    std::shared_ptr<SectorState> m_state;
    SectorRange m_sectors;
    bool m_armed{false};
};

void PoolAllocator::ReleaseHold(SectorState& state, const SectorRange sectors) noexcept
{
    const std::lock_guard<std::mutex> lock(state.mutex);
    auto& hold_counts = state.hold_counts;
    auto& quarantined_sectors = state.quarantined_sectors;
    std::size_t released{0U};
    for (std::size_t index = sectors.start; index < sectors.start + sectors.count; ++index)
    {
        if (hold_counts[index] == 0U)
        {
            score::mw::log::LogError() << "[PoolAllocator] ERROR: Hold released twice for sector " << index;
            continue;
        }
        --hold_counts[index];
        if ((hold_counts[index] == 0U) && quarantined_sectors[index])
        {
            quarantined_sectors[index] = false;
            state.free_sectors[index] = true;
            --state.quarantined_count;
            ++released;
        }
    }
    if (released != 0U)
    {
        score::mw::log::LogInfo() << "[PoolAllocator] Request finished: " << released
                                  << " quarantined chunk(s) returned to the pool (" << state.quarantined_count
                                  << " still quarantined)";
    }
}

PoolAllocator::PoolAllocator(ConstructorTag /* tag */, ShmCreateResult pool, std::size_t slot_size)
    : m_chunk_size{slot_size},
      m_node_id{pool.node_id},
      m_pool_memory_ptr{std::move(pool.memory)},
      m_pool_memory{*m_pool_memory_ptr},
      m_sectors{std::make_shared<SectorState>()}
{
    // Preconditions guaranteed by Create(): pool.memory != null, slot_size > 0, pool_size >= slot_size.
    // Division and dereference are safe.
    const std::size_t sector_count = m_pool_memory.get().size() / slot_size;
    m_sectors->free_sectors.assign(sector_count, true);
    m_sectors->hold_counts.assign(sector_count, 0U);
    m_sectors->quarantined_sectors.assign(sector_count, false);
}

PoolAllocator::~PoolAllocator()
{
    m_pool_memory_ptr.reset();  // on_destroy fires: SHM_DESTROY_OBJECT + IShmRegionRegistry::Unregister
}

score::crypto::Expected<score::cpp::span<std::uint8_t>, AllocationError> PoolAllocator::Allocate(std::size_t size)
{
    const std::lock_guard<std::mutex> lock(m_sectors->mutex);

    if (size == 0)
    {
        return score::crypto::make_unexpected(AllocationError::kInvalidArgument);
    }

    const std::size_t sectors_needed = (size + m_chunk_size - 1U) / m_chunk_size;
    const auto start_sector_index = AllocateContiguousChunks(sectors_needed);
    if (!start_sector_index.has_value())
    {
        if (m_sectors->quarantined_count != 0U)
        {
            score::mw::log::LogWarn() << "[PoolAllocator] Allocation of " << size << " bytes failed while "
                                      << m_sectors->quarantined_count
                                      << " chunk(s) are quarantined by requests the daemon has not finished";
        }
        return score::crypto::make_unexpected(AllocationError::kFragmentationError);
    }

    for (std::size_t sector_offset = 0; sector_offset < sectors_needed; ++sector_offset)
    {
        m_sectors->free_sectors[start_sector_index.value() + sector_offset] = false;
    }

    // Slot is reserved but left uninitialized; populating it (heap->slot copy) is the
    // caller's responsibility, done by IBufferTranscoder::AppendInputBuffer() for input spans.
    return m_pool_memory.get().AsWritableSpan().subspan(start_sector_index.value() * m_chunk_size, size);
}

void PoolAllocator::Deallocate(score::cpp::span<std::uint8_t> slot) noexcept
{
    const std::lock_guard<std::mutex> lock(m_sectors->mutex);

    const auto* const pool_begin = m_pool_memory.get().data();
    const auto* const pool_end = std::next(pool_begin, static_cast<std::ptrdiff_t>(m_pool_memory.get().size()));
    const auto* const slot_begin = slot.data();
    const auto* const slot_end = std::next(slot_begin, static_cast<std::ptrdiff_t>(slot.size()));
    const std::less<const std::uint8_t*> less;
    if (less(slot_begin, pool_begin) || less(pool_end, slot_end))
    {
        score::mw::log::LogError() << "[PoolAllocator] ERROR: Deallocate called with a slot outside this pool";
        return;
    }

    const auto offset = static_cast<std::size_t>(std::distance(pool_begin, slot_begin));
    if (m_chunk_size == 0 || offset % m_chunk_size != 0)
    {
        score::mw::log::LogError() << "[PoolAllocator] ERROR: Deallocate called with misaligned offset";
        return;
    }

    ReleaseChunks(ChunkRange{offset, slot.size()});
}

void PoolAllocator::ReleaseChunks(ChunkRange range) noexcept
{
    const auto offset = range.offset;
    const auto size = range.size;
    const std::size_t start_index = offset / m_chunk_size;
    const std::size_t count = (size + m_chunk_size - 1U) / m_chunk_size;
    SectorState& sectors = *m_sectors;

    if (start_index + count > sectors.free_sectors.size())
    {
        score::mw::log::LogError() << "[PoolAllocator] ERROR: ReleaseChunks out of bounds (start=" << start_index
                                   << " count=" << count << " total=" << sectors.free_sectors.size() << ")";
        return;
    }

    std::size_t quarantined{0U};
    for (std::size_t i = 0; i < count; ++i)
    {
        const std::size_t index = start_index + i;
        if (sectors.hold_counts[index] == 0U)
        {
            sectors.free_sectors[index] = true;
        }
        else if (!sectors.quarantined_sectors[index])
        {
            // The daemon may still read or write this sector for a request the caller stopped waiting for.
            sectors.quarantined_sectors[index] = true;
            ++sectors.quarantined_count;
            ++quarantined;
        }
    }
    if (quarantined != 0U)
    {
        score::mw::log::LogWarn() << "[PoolAllocator] Slot at offset " << offset
                                  << " is still used by an unfinished request: " << quarantined
                                  << " chunk(s) quarantined until it completes (" << sectors.quarantined_count
                                  << " quarantined in total)";
    }
}

std::optional<PoolAllocator::SectorRange> PoolAllocator::ToSectorRange(const ChunkRange range) const noexcept
{
    const std::size_t total = m_sectors->free_sectors.size();
    if ((range.size == 0U) || (range.offset % m_chunk_size != 0U) || ((range.offset / m_chunk_size) >= total))
    {
        return std::nullopt;
    }
    const std::size_t start = range.offset / m_chunk_size;
    const std::size_t count = (range.size + m_chunk_size - 1U) / m_chunk_size;
    if (count > (total - start))
    {
        return std::nullopt;
    }
    return SectorRange{start, count};
}

score::crypto::Expected<std::shared_ptr<const void>, AllocationError> PoolAllocator::Hold(
    const std::size_t offset,
    const std::size_t size) noexcept
{
    const auto sectors = ToSectorRange(ChunkRange{offset, size});
    if (!sectors.has_value())
    {
        score::mw::log::LogError() << "[PoolAllocator] ERROR: Hold called with a range outside the pool (offset="
                                   << offset << " size=" << size << ")";
        return score::crypto::make_unexpected(AllocationError::kInvalidArgument);
    }

    // Allocated before the sectors are marked, so that a failing allocation leaves no hold behind.
    std::shared_ptr<SectorHold> hold{};
    try
    {
        hold = std::make_shared<SectorHold>(m_sectors, sectors.value());
    }
    catch (const std::bad_alloc&)
    {
        score::mw::log::LogError() << "[PoolAllocator] ERROR: Allocation failed while holding pool offset " << offset;
        return score::crypto::make_unexpected(AllocationError::kOutOfMemory);
    }

    const std::lock_guard<std::mutex> lock(m_sectors->mutex);
    const std::size_t end = sectors->start + sectors->count;
    for (std::size_t index = sectors->start; index < end; ++index)
    {
        if (m_sectors->free_sectors[index] || m_sectors->quarantined_sectors[index] ||
            (m_sectors->hold_counts[index] == std::numeric_limits<std::uint32_t>::max()))
        {
            score::mw::log::LogError() << "[PoolAllocator] ERROR: Hold called for a slot that is not allocated (offset="
                                       << offset << " size=" << size << ")";
            return score::crypto::make_unexpected(AllocationError::kInvalidArgument);
        }
    }
    for (std::size_t index = sectors->start; index < end; ++index)
    {
        ++m_sectors->hold_counts[index];
    }
    hold->Arm();
    return std::shared_ptr<const void>{std::move(hold)};
}

std::size_t PoolAllocator::GetQuarantinedChunkCount() const noexcept
{
    const std::lock_guard<std::mutex> lock(m_sectors->mutex);
    return m_sectors->quarantined_count;
}

score::crypto::Expected<std::size_t, AllocationError> PoolAllocator::AllocateContiguousChunks(
    std::size_t sectors_needed) const
{
    const std::vector<bool>& free_sectors = m_sectors->free_sectors;
    if (free_sectors.size() < sectors_needed)
    {
        return score::crypto::make_unexpected(AllocationError::kFragmentationError);
    }

    std::size_t window_start = 0U;
    while (window_start + sectors_needed <= free_sectors.size())
    {
        std::size_t consecutive_free = 0U;
        while (consecutive_free < sectors_needed && free_sectors[window_start + consecutive_free])
        {
            ++consecutive_free;
        }

        if (consecutive_free == sectors_needed)
        {
            return window_start;
        }

        window_start += consecutive_free + 1U;  // skip past the blocker
    }

    return score::crypto::make_unexpected(AllocationError::kFragmentationError);
}

// No mutex required: the pool geometry (base address, size, chunk size) is fixed at construction and never changes.
std::uint64_t PoolAllocator::GetNodeId() const noexcept
{
    return m_node_id;
}

// No mutex required: the pool geometry (base address, size, chunk size) is fixed at construction and never changes.
std::size_t PoolAllocator::GetChunkSize() const noexcept
{
    return m_chunk_size;
}

// No mutex required: the pool geometry (base address, size, chunk size) is fixed at construction and never changes.
// Only the sector state is mutated by Allocate/Deallocate/Hold, and it is not accessed here.
score::crypto::Expected<std::size_t, AllocationError> PoolAllocator::GetOffset(
    score::cpp::span<const std::uint8_t> slot) const
{

    if (slot.empty())
    {
        score::mw::log::LogError() << "[PoolAllocator] ERROR: GetOffset called with empty slot";
        return score::crypto::make_unexpected(AllocationError::kInvalidArgument);
    }

    const auto* const pool_begin = m_pool_memory.get().data();
    const auto* const pool_end = std::next(pool_begin, static_cast<std::ptrdiff_t>(m_pool_memory.get().size()));

    // Validate slot is within this pool's range
    const auto* const slot_begin = slot.data();
    const auto* const slot_end = std::next(slot_begin, static_cast<std::ptrdiff_t>(slot.size()));
    const std::less<const std::uint8_t*> less;
    if (less(slot_begin, pool_begin) || less(pool_end, slot_end))
    {
        score::mw::log::LogError() << "[PoolAllocator] ERROR: GetOffset called with slot outside this pool";
        return score::crypto::make_unexpected(AllocationError::kPoolNotInitialized);
    }

    return static_cast<std::size_t>(std::distance(pool_begin, slot_begin));
}

}  // namespace crypto

}  // namespace score
