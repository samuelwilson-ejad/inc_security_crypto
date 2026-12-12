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
#include "score/crypto/src/daemon/data_manager/data_manager.hpp"
#include "score/crypto/src/daemon/data_manager/data_node.hpp"
#include "score/crypto/src/daemon/data_manager/data_node_accessor.hpp"
#include "score/crypto/src/ipc/message_passing_adapter/ipc_config.h"
#include "score/crypto/src/ipc/message_passing_adapter/server/session/session.h"
#include "score/crypto/src/ipc/message_passing_adapter/server/work_item_execution/fixed_worker_work_item_executor.h"
#include "score/message_passing/i_server_connection.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <deque>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <set>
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
/// Used only where the absence of progress cannot be checked deterministically: a blocked wait.
constexpr std::chrono::milliseconds kBlockedCheck{100};
constexpr std::chrono::seconds kCompletionTimeout{5};
/// Upper bound for the cleanup jobs a test runs; a test that needs more has an unbounded retry loop.
constexpr std::size_t kMaxJobs{16U};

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
        if (m_reject_submissions || (m_rejections_left > 0U))
        {
            if (m_rejections_left > 0U)
            {
                --m_rejections_left;
            }
            return score::crypto::make_unexpected(DaemonErrorCode::kInvalidState);
        }
        m_jobs.push_back(std::move(job));
        return {};
    }

    /// Rejects every submission until called again with false, as an executor that is stopping.
    void RejectSubmissions(const bool reject)
    {
        const std::lock_guard<std::mutex> lock(m_mutex);
        m_reject_submissions = reject;
    }

    /// Rejects only the next @p count submissions.
    void RejectNextSubmissions(const std::size_t count)
    {
        const std::lock_guard<std::mutex> lock(m_mutex);
        m_rejections_left = count;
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

    /// Runs queued jobs, including jobs queued meanwhile, until the queue is empty or @p max_jobs have run.
    std::size_t RunAll(const std::size_t max_jobs)
    {
        std::size_t count{0U};
        while ((count < max_jobs) && RunOldest())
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
    std::size_t m_rejections_left{0U};
};

/// Disconnect cleanup whose outcome per client is scripted by the number of failures before success.
/// It also detects a second invocation for a client ID while one is still running.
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
            bool failed{false};
            {
                const std::lock_guard<std::mutex> lock(m_mutex);
                if (!m_running.insert(client_id).second)
                {
                    ++m_concurrent_invocations;
                }
                const auto attempt = ++m_attempts[client_id];
                const auto override_iterator = m_failure_overrides.find(client_id);
                const auto failures = (override_iterator == m_failure_overrides.end()) ? m_failures_per_client
                                                                                       : override_iterator->second;
                failed = attempt <= failures;
            }
            // Gives an overlapping invocation for the same client ID the chance to be detected.
            std::this_thread::yield();
            {
                const std::lock_guard<std::mutex> lock(m_mutex);
                m_running.erase(client_id);
            }
            if (failed)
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

    std::size_t ConcurrentInvocations() const
    {
        const std::lock_guard<std::mutex> lock(m_mutex);
        return m_concurrent_invocations;
    }

  private:
    const std::uint32_t m_failures_per_client;
    mutable std::mutex m_mutex;
    std::map<ClientId, std::uint32_t> m_attempts;
    std::map<ClientId, std::uint32_t> m_failure_overrides;
    std::set<ClientId> m_running;
    std::size_t m_concurrent_invocations{0U};
};

constexpr std::uint32_t kAlwaysFail{0xFFFFFFFFU};

class SessionRegistryTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        m_registry.StartAcceptConnections();
    }

    void TearDown() override
    {
        // Lets every pending cleanup reach its final outcome, so that no wait of the test stays blocked.
        static_cast<void>(m_submitter.RunAll(kMaxJobs));
        for (auto& wait : m_waits)
        {
            if (wait.wait_for(kCompletionTimeout) != std::future_status::ready)
            {
                // The future's destructor would block forever on the waiting thread: fail fast instead of hanging.
                ADD_FAILURE() << "WaitForAllConnectionsClosed is still blocked at the end of the test";
                static_cast<void>(std::fflush(stdout));
                std::abort();
            }
        }
        EXPECT_EQ(m_cleanup->ConcurrentInvocations(), 0U);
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
            auto cleanup_callback = m_custom_cleanup ? m_custom_cleanup : m_cleanup->Callback();
            return std::make_shared<detail::Session>(
                connection, client_id, submitter, std::move(cleanup_callback), std::move(cleanup_finished_callback));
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
        {
            const std::lock_guard<std::mutex> lock(m_client_ids_mutex);
            m_sessions[&connection] = session;
        }
        session->Disconnect();
    }

    ClientId ClientIdOf(FakeServerConnection& connection)
    {
        const std::lock_guard<std::mutex> lock(m_client_ids_mutex);
        return m_client_ids.at(&connection);
    }

    /// The session of a disconnected connection, without keeping it alive.
    std::weak_ptr<detail::Session> SessionOf(FakeServerConnection& connection)
    {
        const std::lock_guard<std::mutex> lock(m_client_ids_mutex);
        return m_sessions.at(&connection);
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

    /// Starts WaitForAllConnectionsClosed on its own thread. TearDown fails the test if it never returns.
    std::future<void>& WaitForAllConnectionsClosedAsync()
    {
        m_waits.push_back(std::async(std::launch::async, [this] {
            m_registry.WaitForAllConnectionsClosed();
        }));
        return m_waits.back();
    }

    SessionRegistry m_registry;
    ManualCleanupSubmitter m_submitter;
    std::unique_ptr<ScriptedCleanup> m_cleanup{std::make_unique<ScriptedCleanup>(0U)};
    DisconnectCleanupCallback m_custom_cleanup{};
    std::mutex m_client_ids_mutex;
    std::map<score::message_passing::IServerConnection*, ClientId> m_client_ids;
    std::map<score::message_passing::IServerConnection*, std::weak_ptr<detail::Session>> m_sessions;
    // Declared last, so that the waiting threads are joined before the registry is destroyed.
    std::deque<std::future<void>> m_waits;
};

TEST_F(SessionRegistryTest, SuccessfulCleanupReleasesReservationAndSession)
{
    UseCleanup(0U);
    FakeServerConnection connection{kUidA};
    ASSERT_TRUE(Connect(connection).has_value());

    ASSERT_NO_FATAL_FAILURE(Disconnect(connection));
    EXPECT_EQ(m_submitter.RunAll(kMaxJobs), 1U);

    EXPECT_EQ(m_cleanup->Attempts(ClientIdOf(connection)), 1U);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 0U);
    EXPECT_TRUE(SessionOf(connection).expired());
}

TEST_F(SessionRegistryTest, FailedCleanupQuarantinesClientAndRetainsCapacity)
{
    UseCleanup(kAlwaysFail);
    auto connections = FillCapacity(kUidA);

    ASSERT_NO_FATAL_FAILURE(Disconnect(*connections.front()));
    ASSERT_TRUE(m_submitter.RunOldest());

    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
    // The reservation of the quarantined client still counts against the global capacity.
    FakeServerConnection other_uid{kUidB};
    const auto result = Connect(other_uid);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kProviderBusy);
}

TEST_F(SessionRegistryTest, FailedCleanupIsRetriedOnTheCleanupSubmitter)
{
    UseCleanup(kAlwaysFail);
    FakeServerConnection connection{kUidA};
    ASSERT_TRUE(Connect(connection).has_value());

    ASSERT_NO_FATAL_FAILURE(Disconnect(connection));
    ASSERT_TRUE(m_submitter.RunOldest());

    // The retry is submitted as a new cleanup job instead of running inline on the reporting thread.
    EXPECT_EQ(m_cleanup->Attempts(ClientIdOf(connection)), 1U);
    EXPECT_EQ(m_submitter.QueuedJobs(), 1U);
    EXPECT_FALSE(SessionOf(connection).expired());
}

TEST_F(SessionRegistryTest, SuccessfulRetryReleasesCapacityAndSession)
{
    UseCleanup(ipc::kMaxDisconnectCleanupRetries);
    auto connections = FillCapacity(kUidA);
    const auto quarantined_client_id = ClientIdOf(*connections.front());

    ASSERT_NO_FATAL_FAILURE(Disconnect(*connections.front()));
    ASSERT_TRUE(m_submitter.RunOldest());
    ASSERT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
    FakeServerConnection rejected{kUidB};
    ASSERT_FALSE(Connect(rejected).has_value());

    EXPECT_EQ(m_submitter.RunAll(kMaxJobs), ipc::kMaxDisconnectCleanupRetries);

    EXPECT_EQ(m_cleanup->Attempts(quarantined_client_id), 1U + ipc::kMaxDisconnectCleanupRetries);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 0U);
    EXPECT_TRUE(SessionOf(*connections.front()).expired());
    FakeServerConnection admitted{kUidB};
    EXPECT_TRUE(Connect(admitted).has_value());
}

TEST_F(SessionRegistryTest, RetriesStopAfterBudgetAndClientStaysQuarantined)
{
    UseCleanup(kAlwaysFail);
    auto connections = FillCapacity(kUidA);
    const auto client_id = ClientIdOf(*connections.front());

    ASSERT_NO_FATAL_FAILURE(Disconnect(*connections.front()));
    EXPECT_EQ(m_submitter.RunAll(kMaxJobs), 1U + ipc::kMaxDisconnectCleanupRetries);

    EXPECT_EQ(m_cleanup->Attempts(client_id), 1U + ipc::kMaxDisconnectCleanupRetries);
    EXPECT_EQ(m_submitter.QueuedJobs(), 0U);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
    // The quarantine keeps the reservation, not the session.
    EXPECT_TRUE(SessionOf(*connections.front()).expired());
    FakeServerConnection rejected{kUidB};
    const auto result = Connect(rejected);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kProviderBusy);
}

// Covers only that retries target the quarantined client ID and that IDs handed out meanwhile differ from it.
// Generations are monotonic, so this does not reach the wrap-around in GenerateClientId that skips occupied IDs.
TEST_F(SessionRegistryTest, RetryIsMadeForTheQuarantinedClientId)
{
    UseCleanup(kAlwaysFail);
    FakeServerConnection quarantined{kUidA};
    ASSERT_TRUE(Connect(quarantined).has_value());
    const auto quarantined_client_id = ClientIdOf(quarantined);
    ASSERT_NO_FATAL_FAILURE(Disconnect(quarantined));
    EXPECT_EQ(m_submitter.RunAll(kMaxJobs), 1U + ipc::kMaxDisconnectCleanupRetries);
    ASSERT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);

    std::vector<std::unique_ptr<FakeServerConnection>> connections;
    for (std::uint32_t index = 1U; index < ipc::kMaxTotalConnections; ++index)
    {
        connections.push_back(std::make_unique<FakeServerConnection>(kUidA));
        ASSERT_TRUE(Connect(*connections.back()).has_value());
        EXPECT_NE(ClientIdOf(*connections.back()), quarantined_client_id);
    }
    EXPECT_EQ(m_cleanup->CleanedClients(), 1U);
    EXPECT_EQ(m_cleanup->Attempts(quarantined_client_id), 1U + ipc::kMaxDisconnectCleanupRetries);
}

TEST_F(SessionRegistryTest, RejectedFirstSubmissionIsRetried)
{
    UseCleanup(0U);
    FakeServerConnection connection{kUidA};
    ASSERT_TRUE(Connect(connection).has_value());

    // The first submission fails inside Disconnect; its retry is submitted from the same call.
    m_submitter.RejectNextSubmissions(1U);
    ASSERT_NO_FATAL_FAILURE(Disconnect(connection));
    EXPECT_EQ(m_cleanup->Attempts(ClientIdOf(connection)), 0U);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
    ASSERT_EQ(m_submitter.QueuedJobs(), 1U);

    EXPECT_EQ(m_submitter.RunAll(kMaxJobs), 1U);
    EXPECT_EQ(m_cleanup->Attempts(ClientIdOf(connection)), 1U);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 0U);
    EXPECT_TRUE(SessionOf(connection).expired());
}

TEST_F(SessionRegistryTest, RetrySubmissionFailureKeepsClientQuarantined)
{
    UseCleanup(1U);
    FakeServerConnection connection{kUidA};
    ASSERT_TRUE(Connect(connection).has_value());
    ASSERT_NO_FATAL_FAILURE(Disconnect(connection));

    // The first attempt runs, but its retry cannot be submitted.
    m_submitter.RejectSubmissions(true);
    ASSERT_TRUE(m_submitter.RunOldest());

    EXPECT_EQ(m_submitter.QueuedJobs(), 0U);
    EXPECT_EQ(m_cleanup->Attempts(ClientIdOf(connection)), 1U);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
    EXPECT_TRUE(SessionOf(connection).expired());
    auto& wait = WaitForAllConnectionsClosedAsync();
    EXPECT_EQ(wait.wait_for(kCompletionTimeout), std::future_status::ready);
}

TEST_F(SessionRegistryTest, ShutdownWaitWaitsForCleanupRetry)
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
    ASSERT_EQ(m_submitter.QueuedJobs(), 1U);

    // The first attempt failed and its retry is queued: the client is not yet in its final state.
    auto& wait = WaitForAllConnectionsClosedAsync();
    EXPECT_EQ(wait.wait_for(kBlockedCheck), std::future_status::timeout);

    EXPECT_EQ(m_submitter.RunAll(kMaxJobs), ipc::kMaxDisconnectCleanupRetries);
    EXPECT_EQ(wait.wait_for(kCompletionTimeout), std::future_status::ready);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
}

TEST_F(SessionRegistryTest, RetryIsCountedAsOnePendingDisconnect)
{
    UseCleanup(0U);
    FakeServerConnection failing{kUidA};
    ASSERT_TRUE(Connect(failing).has_value());
    m_cleanup->SetFailures(ClientIdOf(failing), kAlwaysFail);
    FakeServerConnection succeeding{kUidB};
    ASSERT_TRUE(Connect(succeeding).has_value());

    ASSERT_NO_FATAL_FAILURE(Disconnect(failing));
    ASSERT_NO_FATAL_FAILURE(Disconnect(succeeding));
    ASSERT_EQ(m_submitter.QueuedJobs(), 2U);
    auto& wait = WaitForAllConnectionsClosedAsync();

    // First attempt of the failing client: its retry is queued after the other client's cleanup.
    ASSERT_TRUE(m_submitter.RunOldest());
    ASSERT_EQ(m_submitter.QueuedJobs(), 2U);
    EXPECT_EQ(wait.wait_for(kBlockedCheck), std::future_status::timeout);

    // Final outcome of the failing client: the other client's disconnect is still pending.
    ASSERT_TRUE(m_submitter.RunNewest());
    ASSERT_EQ(m_submitter.QueuedJobs(), 1U);
    EXPECT_EQ(wait.wait_for(kBlockedCheck), std::future_status::timeout);

    ASSERT_TRUE(m_submitter.RunOldest());
    EXPECT_EQ(wait.wait_for(kCompletionTimeout), std::future_status::ready);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
    ASSERT_EQ(m_submitter.QueuedJobs(), 0U);

    // The count did not underflow: a later disconnect is waited for again.
    FakeServerConnection later{kUidB};
    ASSERT_TRUE(Connect(later).has_value());
    ASSERT_NO_FATAL_FAILURE(Disconnect(later));
    auto& later_wait = WaitForAllConnectionsClosedAsync();
    EXPECT_EQ(later_wait.wait_for(kBlockedCheck), std::future_status::timeout);
    ASSERT_TRUE(m_submitter.RunOldest());
    EXPECT_EQ(later_wait.wait_for(kCompletionTimeout), std::future_status::ready);
}

TEST_F(SessionRegistryTest, CleanupRetryIsRejectedUnlessTheLastAttemptFailed)
{
    UseCleanup(0U);
    FakeServerConnection connection{kUidA};
    ASSERT_TRUE(Connect(connection).has_value());
    const auto session = m_registry.FindSessionForRequest(connection);
    ASSERT_NE(session, nullptr);

    // Active session.
    auto result = session->TryScheduleCleanupRetry();
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidState);
    EXPECT_EQ(m_submitter.QueuedJobs(), 0U);

    // Session whose cleanup succeeded.
    ASSERT_NO_FATAL_FAILURE(Disconnect(connection));
    EXPECT_EQ(m_submitter.RunAll(kMaxJobs), 1U);
    result = session->TryScheduleCleanupRetry();
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidState);
    EXPECT_EQ(m_submitter.QueuedJobs(), 0U);
    EXPECT_EQ(m_cleanup->Attempts(ClientIdOf(connection)), 1U);
}

// Uses the real DataManager with the call the daemon's disconnect cleanup makes. The first attempt is aborted by an
// exception before it reaches the DataManager; the retry removes every node and the client ID is released.
TEST_F(SessionRegistryTest, RetryAfterAbortedCleanupRemovesNodesOfRealDataManager)
{
    auto data_manager = std::make_shared<daemon::data_manager::DataManager>();
    auto attempts = std::make_shared<std::atomic<std::uint32_t>>(0U);
    m_custom_cleanup = [data_manager, attempts](const ClientId client_id) -> CleanupResult {
        if (attempts->fetch_add(1U) == 0U)
        {
            throw std::bad_alloc{};
        }
        return data_manager->deleteClientNodes(client_id, true);
    };
    FakeServerConnection connection{kUidA};
    ASSERT_TRUE(Connect(connection).has_value());
    const auto client_id = ClientIdOf(connection);
    const auto root = data_manager->addNode(client_id, std::make_shared<daemon::data_manager::DataNode>());
    ASSERT_TRUE(root.has_value());
    const auto child =
        data_manager->addChildNode(client_id, root.value(), std::make_shared<daemon::data_manager::DataNode>());
    ASSERT_TRUE(child.has_value());

    ASSERT_NO_FATAL_FAILURE(Disconnect(connection));
    ASSERT_TRUE(m_submitter.RunOldest());
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 1U);
    EXPECT_TRUE(data_manager->getNodeAccessor(client_id, child.value()).has_value());

    EXPECT_EQ(m_submitter.RunAll(kMaxJobs), 1U);
    EXPECT_EQ(attempts->load(), 2U);
    EXPECT_EQ(m_registry.GetQuarantinedConnectionCount(), 0U);
    EXPECT_FALSE(data_manager->getNodeAccessor(client_id, root.value()).has_value());
    EXPECT_FALSE(data_manager->getNodeAccessor(client_id, child.value()).has_value());
    // Calling the cleanup again is safe and still reports that nothing of the client is left.
    EXPECT_TRUE(data_manager->deleteClientNodes(client_id, true).has_value());
}

class NullRequestHandler final : public daemon::control_plane::IRequestHandler
{
  public:
    daemon::control_plane::ControlResponse processRequest(daemon::control_plane::ControlRequest&) override
    {
        return {};
    }
};

/// Stops and joins the executor however the test ends.
class ExecutorGuard final
{
  public:
    explicit ExecutorGuard(FixedWorkerWorkItemExecutor& executor) noexcept : m_executor(executor) {}
    ~ExecutorGuard()
    {
        m_executor.Shutdown();
        m_executor.Join();
    }
    ExecutorGuard(const ExecutorGuard&) = delete;
    ExecutorGuard& operator=(const ExecutorGuard&) = delete;

  private:
    FixedWorkerWorkItemExecutor& m_executor;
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
    const ExecutorGuard executor_guard{executor};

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

    // The wait includes the retries.
    auto& wait = WaitForAllConnectionsClosedAsync();
    ASSERT_EQ(wait.wait_for(kCompletionTimeout), std::future_status::ready);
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
}

}  // namespace
}  // namespace score::crypto::ipc::message_passing
