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

#ifndef SCORE_CRYPTO_API_DATA_PLANE_SRC_DATA_PLANE_TEST_DOUBLES_HPP
#define SCORE_CRYPTO_API_DATA_PLANE_SRC_DATA_PLANE_TEST_DOUBLES_HPP

/// @file data_plane_test_doubles.hpp
/// @brief TEST ONLY: heap-backed IReadWriteMemory standing in for a mapped pool SHM region.

#include "score/crypto/common/i_memory.hpp"

#include <cstddef>
#include <cstdint>
#include <variant>
#include <vector>

namespace score::crypto::test
{

class HeapMemory final : public IReadWriteMemory
{
  public:
    explicit HeapMemory(const std::size_t size) : m_buffer(size, 0U) {}

    const std::uint8_t* data() const noexcept override
    {
        return m_buffer.data();
    }

    std::uint8_t* data() noexcept override
    {
        return m_buffer.data();
    }

    std::size_t size() const noexcept override
    {
        return m_buffer.size();
    }

    score::cpp::span<const std::uint8_t> AsSpan() const noexcept override
    {
        return score::cpp::span<const std::uint8_t>{m_buffer.data(), m_buffer.size()};
    }

    score::cpp::span<std::uint8_t> AsWritableSpan() noexcept override
    {
        return score::cpp::span<std::uint8_t>{m_buffer.data(), m_buffer.size()};
    }

    score::Result<std::monostate> Resize(const std::size_t /*new_size*/) override
    {
        return std::monostate{};
    }

  private:
    std::vector<std::uint8_t> m_buffer;
};

}  // namespace score::crypto::test

#endif  // SCORE_CRYPTO_API_DATA_PLANE_SRC_DATA_PLANE_TEST_DOUBLES_HPP
