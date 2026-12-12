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

#include "score/crypto/src/ipc/message_passing_adapter/server/session/session_registry.h"

#include "score/crypto/src/daemon/control_plane/i_request_handler.hpp"
#include "score/crypto/src/ipc/message_passing_adapter/ipc_config.h"
#include "score/crypto/src/ipc/message_passing_adapter/server/session/session.h"
#include "score/crypto/src/ipc/message_passing_adapter/server/work_item_execution/fixed_worker_work_item_executor.h"
#include "score/message_passing/i_server_connection.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

namespace score::crypto::ipc::message_passing
{
namespace
{

using score::crypto::daemon::common::ClientId;
using score::crypto::daemon::common::DaemonErrorCode;
using CleanupResult = score::crypto::Expected<std::monostate, DaemonErrorCode>;

constexpr uid_t kUidA{1000U};
constexpr uid_t kUidB{2000U};
constexpr std::chrono::milliseconds kBlockedCheck{100};
constexpr std::chrono::seconds kCompletionTimeout{5};

/// Transport connection stand-in; the registry only uses its address as a key.
class FakeServerConnection final : public score::message_passing::IServerConnection
{
  public:
    explicit FakeServerConnection(const uid_t uid) noexcept : m_identity{0, uid, 0} {}

    const score::message_passing::ClientIdentity& GetClientIdentity() const& noexcept override
    {
        return m_identity;
    }
    score::message_passing::UserData& GetUserData() noexcept override
    {
        return m_user_data;
    }
    score::cpp::expected_blank<score::os::Error> Reply(score::cpp::span<const std::uint8_t>) noexcept override
    {
        return {};
    }
    score::cpp::expected_blank<score::os::Error> Notify(score::cpp::span<const std::uint8_t>) noexcept override
    {
        return {};
    }
    void RequestDisconnect() noexcept override {}

  private:
    score::message_passing::ClientIdentity m_identity;
    score::message_passing::UserData m_user_data{};
};

/// Cleanup submitter that queues cleanup jobs until the test runs them.
class ManualCleanupSubmitter final : public IWorkItemSubmitter
{
  public:
    score::crypto::Expected<std::monostate, DaemonErrorCode> TrySubmitWorkItem(WorkItemSubmission,
                                                                               WorkItemJob) noexcept override
    {
        return score::crypto::make_unexpected(DaemonErrorCode::kInvalidState);
    }

    score::crypto::Expected<std::monostate, DaemonErrorCode> TrySubmitCleanup(CleanupJob job) noexcept override
    {
        const std::lock_guard<std::mutex> lock(m_mutex);
        if (m_reject_submissions)
        {
            return score::crypto::make_unexpected(DaemonErrorCode::kInvalidState);
        }
        m_jobs.push_back(std::move(job));
        return {};
    }

    void RejectSubmissions(const bool reject)
    {
        const std::lock_guard<std::mutex> lock(m_mutex);
        m_reject_submissions = reject;
    }

    std::size_t QueuedJobs() const
    {
        const std::lock_guard<std::mutex> lock(m_mutex);
        return m_jobs.size();
    }

    /// Runs the oldest queued job. Returns false when nothing was queued.
    bool RunOldest()
    {
        return RunOne(true);
    }

    /// Runs the most recently queued job. Returns false when nothing was queued.
    bool RunNewest()
    {
        return RunOne(false);
    }

    /// Runs queued jobs, including jobs queued meanwhile, until the queue is empty.
    std::size_t RunAll()
    {
        std::size_t count{0U};
        while (RunOldest())
        {
            ++count;
        }
        return count;
    }

  private:
    bool RunOne(const bool oldest)
    {
        CleanupJob job;
        {
            const std::lock_guard<std::mutex> lock(m_mutex);
            if (m_jobs.empty())
            {
                return false;
            }
            if (oldest)
            {
                job = std::move(m_jobs.front());
                m_jobs.pop_front();
            }
            else
            {
                job = std::move(m_jobs.back());
                m_jobs.pop_back();
            }
        }
        static_cast<void>(job());
        return true;
    }

    mutable std::mutex m_mutex;
    std::deque<CleanupJob> m_jobs;
    bool m_reject_submissions{false};
};

/// Disconnect cleanup whose outcome per client is scripted by the number of failures before success.
class ScriptedCleanup final
{
  public:
    explicit ScriptedCleanup(const std::uint32_t failures_per_client) noexcept
        : m_failures_per_client(failures_per_client)
    {
    }

    DisconnectCleanupCallback Callback()
    {
        return [this](const ClientId client_id) -> CleanupResult {
            const std::lock_guard<std::mutex> lock(m_mutex);
            const auto attempt = ++m_attempts[client_id];
            const auto override_iterator = m_failure_overrides.find(client_id);
            const auto failures =
                (override_iterator == m_failure_overrides.end()) ? m_failures_per_client : override_iterator->second;
            if (attempt <= failures)
            {
                return score::crypto::make_unexpected(DaemonErrorCode::kInternalError);
            }
            return {};
        };
    }

    void SetFailures(const ClientId client_id, const std::uint32_t failures)
    {
        const std::lock_guard<std::mutex> lock(m_mutex);
        m_failure_overrides[client_id] = failures;
    }

    std::uint32_t Attempts(const ClientId client_id) const
    {
        const std::lock_guard<std::mutex> lock(m_mutex);
        const auto iterator = m_attempts.find(client_id);
        return (iterator == m_attempts.end()) ? 0U : iterator->second;
    }

    std::size_t CleanedClients() const
    {
        const std::lock_guard<std::mutex> lock(m_mutex);
        return m_attempts.size();
    }

  private:
    const std::uint32_t m_failures_per_client;
    mutable std::mutex m_mutex;
    std::map<ClientId, std::uint32_t> m_attempts;
    std::map<ClientId, std::uint32_t> m_failure_overrides;
};

constexpr std::uint32_t kAlwaysFail{0xFFFFFFFFU};

class SessionRegistryTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        m_registry.StartAcceptConnections();
    }

    void UseCleanup(const std::uint32_t failures_per_client)
    {
        m_cleanup = std::make_unique<ScriptedCleanup>(failures_per_client);
    }

    SessionRegistry::SessionFactory MakeFactory(IWorkItemSubmitter& submitter)
    {
        return [this, &submitter](score::message_passing::IServerConnection& connection,
                                  const ClientId client_id,
                                  detail::Session::CleanupFinishedCallback cleanup_finished_callback) {
            {
                const std::lock_guard<std::mutex> lock(m_client_ids_mutex);
                m_client_ids[&connection] = client_id;
            }
            return std::make_shared<detail::Session>(
                connection, client_id, submitter, m_cleanup->Callback(), std::move(cleanup_finished_callback));
        };
    }

    score::crypto::Expected<std::monostate, DaemonErrorCode> Connect(FakeServerConnection& connection)
    {
        return Connect(connection, m_submitter);
    }

    score::crypto::Expected<std::monostate, DaemonErrorCode> Connect(FakeServerConnection& connection,
                                                                     IWorkItemSubmitter& submitter)
    {
        return m_registry.TryRegisterAuthorizedConnection(
            connection, connection.GetClientIdentity().uid, MakeFactory(submitter));
    }

    void Disconnect(FakeServerConnection& connection)
    {
        const auto session = m_registry.DetachConnection(connection);
        ASSERT_NE(session, nullptr);
        session->Disconnect();
    }

    ClientId ClientIdOf(FakeServerConnection& connection)
    {
        const std::lock_guard<std::mutex> lock(m_client_ids_mutex);
        return m_client_ids.at(&connection);
    }

    /// Fills the global capacity with connections of one UID.
    std::vector<std::unique_ptr<FakeServerConnection>> FillCapacity(const uid_t uid)
    {
        std::vector<std::unique_ptr<FakeServerConnection>> connections;
        for (std::uint32_t index = 0U; index < ipc::kMaxTotalConnections; ++index)
        {
            connections.push_back(std::make_unique<FakeServerConnection>(uid));
            EXPECT_TRUE(Connect(*connections.back()).has_value());
        }
        return connections;
    }

    std::future<void> WaitForAllConnectionsClosedAsync()
    {
        return std::async(std::launch::async, [this] {
            m_registry.WaitForAllConnectionsClosed();
        });
    }

    SessionRegistry m_registry;
    ManualCleanupSubmitter m_submitter;
    std::unique_ptr<ScriptedCleanup> m_cleanup{std::make_unique<ScriptedCleanup>(0U)};
    std::mutex m_client_ids_mutex;
    std::map<score::message_passing::IServerConnection*, ClientId> m_client_ids;
};

TEST_F(SessionRegistryTest, SuccessfulCleanupReleasesReservationWithoutQuarantine)
{
    UseCleanup(0U);
    FakeServerConnection connection{kUidA};
    ASSERT_TRUE(Connect(connection).has_value());

    Disconnect(connection);
    EXPECT_EQ(m_submitter.RunAll(), 1U);

    EXPECT_EQ(m_cleanup->Attempts(ClientIdOf(connection)), 1U);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 0U);
}

TEST_F(SessionRegistryTest, FailedCleanupQuarantinesClientAndRetainsCapacity)
{
    UseCleanup(kAlwaysFail);
    auto connections = FillCapacity(kUidA);

    Disconnect(*connections.front());
    ASSERT_TRUE(m_submitter.RunOldest());

    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
    // The global and per-UID reservations of the quarantined client are retained.
    FakeServerConnection same_uid{kUidA};
    FakeServerConnection other_uid{kUidB};
    const auto same_uid_result = Connect(same_uid);
    const auto other_uid_result = Connect(other_uid);
    ASSERT_FALSE(same_uid_result.has_value());
    EXPECT_EQ(same_uid_result.error(), DaemonErrorCode::kProviderBusy);
    ASSERT_FALSE(other_uid_result.has_value());
    EXPECT_EQ(other_uid_result.error(), DaemonErrorCode::kProviderBusy);
}

TEST_F(SessionRegistryTest, FailedCleanupIsRetriedOnTheCleanupSubmitter)
{
    UseCleanup(kAlwaysFail);
    FakeServerConnection connection{kUidA};
    ASSERT_TRUE(Connect(connection).has_value());

    Disconnect(connection);
    ASSERT_TRUE(m_submitter.RunOldest());

    // The retry is submitted as a new cleanup job instead of running inline on the reporting thread.
    EXPECT_EQ(m_cleanup->Attempts(ClientIdOf(connection)), 1U);
    EXPECT_EQ(m_submitter.QueuedJobs(), 1U);
}

TEST_F(SessionRegistryTest, SuccessfulRetryReleasesGlobalAndUidCapacity)
{
    UseCleanup(1U);
    auto connections = FillCapacity(kUidA);
    const auto quarantined_client_id = ClientIdOf(*connections.front());

    Disconnect(*connections.front());
    ASSERT_TRUE(m_submitter.RunOldest());
    ASSERT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
    FakeServerConnection rejected{kUidA};
    ASSERT_FALSE(Connect(rejected).has_value());

    ASSERT_TRUE(m_submitter.RunOldest());

    EXPECT_EQ(m_cleanup->Attempts(quarantined_client_id), 2U);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 0U);
    EXPECT_EQ(m_submitter.QueuedJobs(), 0U);
    FakeServerConnection admitted{kUidA};
    EXPECT_TRUE(Connect(admitted).has_value());
    EXPECT_NE(ClientIdOf(admitted), quarantined_client_id);
}

TEST_F(SessionRegistryTest, LastRetryWithinBudgetReleasesCapacity)
{
    UseCleanup(ipc::kMaxDisconnectCleanupRetries);
    auto connections = FillCapacity(kUidA);
    const auto client_id = ClientIdOf(*connections.front());

    Disconnect(*connections.front());
    EXPECT_EQ(m_submitter.RunAll(), 1U + ipc::kMaxDisconnectCleanupRetries);

    EXPECT_EQ(m_cleanup->Attempts(client_id), 1U + ipc::kMaxDisconnectCleanupRetries);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 0U);
    FakeServerConnection admitted{kUidB};
    EXPECT_TRUE(Connect(admitted).has_value());
}

TEST_F(SessionRegistryTest, RetriesStopAfterBudgetAndClientStaysQuarantined)
{
    UseCleanup(kAlwaysFail);
    auto connections = FillCapacity(kUidA);
    const auto client_id = ClientIdOf(*connections.front());

    Disconnect(*connections.front());
    EXPECT_EQ(m_submitter.RunAll(), 1U + ipc::kMaxDisconnectCleanupRetries);

    EXPECT_EQ(m_cleanup->Attempts(client_id), 1U + ipc::kMaxDisconnectCleanupRetries);
    EXPECT_EQ(m_submitter.QueuedJobs(), 0U);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
    FakeServerConnection rejected{kUidB};
    const auto result = Connect(rejected);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kProviderBusy);
}

TEST_F(SessionRegistryTest, QuarantinedClientIdIsNotReusedAndIsTheOneRetried)
{
    UseCleanup(kAlwaysFail);
    FakeServerConnection quarantined{kUidA};
    ASSERT_TRUE(Connect(quarantined).has_value());
    const auto quarantined_client_id = ClientIdOf(quarantined);
    Disconnect(quarantined);
    EXPECT_EQ(m_submitter.RunAll(), 1U + ipc::kMaxDisconnectCleanupRetries);
    ASSERT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);

    // Fill the remaining capacity with the same UID: no new connection inherits the quarantined client ID.
    std::vector<std::unique_ptr<FakeServerConnection>> connections;
    for (std::uint32_t index = 1U; index < ipc::kMaxTotalConnections; ++index)
    {
        connections.push_back(std::make_unique<FakeServerConnection>(kUidA));
        ASSERT_TRUE(Connect(*connections.back()).has_value());
        EXPECT_NE(ClientIdOf(*connections.back()), quarantined_client_id);
    }
    // Every cleanup attempt was made for the quarantined client ID and no other client was cleaned up.
    EXPECT_EQ(m_cleanup->CleanedClients(), 1U);
    EXPECT_EQ(m_cleanup->Attempts(quarantined_client_id), 1U + ipc::kMaxDisconnectCleanupRetries);
}

TEST_F(SessionRegistryTest, RetrySubmissionFailureKeepsClientQuarantined)
{
    UseCleanup(1U);
    FakeServerConnection connection{kUidA};
    ASSERT_TRUE(Connect(connection).has_value());
    Disconnect(connection);

    // The executor is stopping: the first attempt runs, but its retry cannot be submitted.
    m_submitter.RejectSubmissions(true);
    ASSERT_TRUE(m_submitter.RunOldest());

    EXPECT_EQ(m_submitter.QueuedJobs(), 0U);
    EXPECT_EQ(m_cleanup->Attempts(ClientIdOf(connection)), 1U);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
    auto wait = WaitForAllConnectionsClosedAsync();
    EXPECT_EQ(wait.wait_for(kCompletionTimeout), std::future_status::ready);
}

TEST_F(SessionRegistryTest, ShutdownWaitDoesNotWaitForRetries)
{
    UseCleanup(kAlwaysFail);
    FakeServerConnection connection{kUidA};
    ASSERT_TRUE(Connect(connection).has_value());

    const auto detached = m_registry.DetachAllConnections();
    ASSERT_TRUE(detached.has_value());
    for (const auto& session : detached.value())
    {
        session->Disconnect();
    }
    ASSERT_TRUE(m_submitter.RunOldest());

    // The first attempt failed and a retry is queued; shutdown does not wait for it.
    EXPECT_EQ(m_submitter.QueuedJobs(), 1U);
    auto wait = WaitForAllConnectionsClosedAsync();
    EXPECT_EQ(wait.wait_for(kCompletionTimeout), std::future_status::ready);

    // Retries still run to their bounded end after the wait has returned.
    EXPECT_EQ(m_submitter.RunAll(), ipc::kMaxDisconnectCleanupRetries);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
}

TEST_F(SessionRegistryTest, RetryResultDoesNotDecrementPendingDisconnects)
{
    UseCleanup(0U);
    FakeServerConnection failing{kUidA};
    ASSERT_TRUE(Connect(failing).has_value());
    m_cleanup->SetFailures(ClientIdOf(failing), kAlwaysFail);
    FakeServerConnection succeeding{kUidB};
    ASSERT_TRUE(Connect(succeeding).has_value());

    Disconnect(failing);
    Disconnect(succeeding);
    ASSERT_EQ(m_submitter.QueuedJobs(), 2U);
    auto wait = WaitForAllConnectionsClosedAsync();

    // First attempt of the failing client: one disconnect is still pending.
    ASSERT_TRUE(m_submitter.RunOldest());
    EXPECT_EQ(wait.wait_for(kBlockedCheck), std::future_status::timeout);

    // Its retries must not count as the pending disconnect of the other client.
    for (std::uint32_t retry = 0U; retry < ipc::kMaxDisconnectCleanupRetries; ++retry)
    {
        ASSERT_EQ(m_submitter.QueuedJobs(), 2U);
        ASSERT_TRUE(m_submitter.RunNewest());
    }
    EXPECT_EQ(wait.wait_for(kBlockedCheck), std::future_status::timeout);

    ASSERT_TRUE(m_submitter.RunOldest());
    EXPECT_EQ(wait.wait_for(kCompletionTimeout), std::future_status::ready);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
    ASSERT_EQ(m_submitter.QueuedJobs(), 0U);

    // The count did not underflow: a later disconnect is waited for again.
    FakeServerConnection later{kUidB};
    ASSERT_TRUE(Connect(later).has_value());
    Disconnect(later);
    auto later_wait = WaitForAllConnectionsClosedAsync();
    EXPECT_EQ(later_wait.wait_for(kBlockedCheck), std::future_status::timeout);
    ASSERT_TRUE(m_submitter.RunOldest());
    EXPECT_EQ(later_wait.wait_for(kCompletionTimeout), std::future_status::ready);
}

class NullRequestHandler final : public daemon::control_plane::IRequestHandler
{
  public:
    daemon::control_plane::ControlResponse processRequest(daemon::control_plane::ControlRequest&) override
    {
        return {};
    }
};

TEST_F(SessionRegistryTest, ConcurrentRetriesAndAdmissionsReleaseAllCapacity)
{
    // Every client's first cleanup fails, so each one is quarantined and recovered by a retry while other
    // threads keep connecting and disconnecting.
    UseCleanup(1U);
    FixedWorkerWorkItemExecutor executor{4U, ipc::kCleanupQueueCapacity};
    ASSERT_TRUE(executor.Start([] {
        return std::make_unique<NullRequestHandler>();
    }));

    constexpr std::size_t kThreads{4U};
    constexpr std::size_t kConnectionsPerThread{64U};
    std::vector<std::vector<std::unique_ptr<FakeServerConnection>>> connections(kThreads);
    std::atomic<std::size_t> admitted{0U};
    std::vector<std::thread> threads;
    for (std::size_t thread_index = 0U; thread_index < kThreads; ++thread_index)
    {
        threads.emplace_back([this, &executor, &connections, &admitted, thread_index] {
            const auto uid = static_cast<uid_t>(kUidA + thread_index);
            for (std::size_t index = 0U; index < kConnectionsPerThread; ++index)
            {
                connections[thread_index].push_back(std::make_unique<FakeServerConnection>(uid));
                auto& connection = *connections[thread_index].back();
                if (Connect(connection, executor).has_value())
                {
                    admitted.fetch_add(1U);
                    const auto session = m_registry.DetachConnection(connection);
                    if (session != nullptr)
                    {
                        session->Disconnect();
                    }
                }
            }
        });
    }
    for (auto& thread : threads)
    {
        thread.join();
    }
    m_registry.WaitForAllConnectionsClosed();

    // Retries are not part of the wait above; give them a bounded time to complete.
    const auto deadline = std::chrono::steady_clock::now() + kCompletionTimeout;
    while ((m_registry.GetQuarantinedConnectionCount() != 0U) && (std::chrono::steady_clock::now() < deadline))
    {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 0U);
    EXPECT_GT(admitted.load(), 0U);
    EXPECT_EQ(m_cleanup->CleanedClients(), admitted.load());

    // All capacity is available again.
    std::vector<std::unique_ptr<FakeServerConnection>> after;
    for (std::uint32_t index = 0U; index < ipc::kMaxTotalConnections; ++index)
    {
        after.push_back(std::make_unique<FakeServerConnection>(kUidB));
        EXPECT_TRUE(Connect(*after.back(), executor).has_value());
    }

    executor.Shutdown();
    executor.Join();
}

}  // namespace
}  // namespace score::crypto::ipc::message_passing
