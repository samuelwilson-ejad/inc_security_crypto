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

#include "score/crypto/src/daemon/cert_management/slot/cert_slot_manager.hpp"

#include "score/crypto/src/daemon/cert_management/slot/slot_handler_factory.hpp"
#include "score/crypto/src/daemon/config/inc/config.hpp"
#include "score/crypto/src/daemon/provider/provider_manager.hpp"

#include <gtest/gtest.h>

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
namespace cert = score::crypto::daemon::cert_management;
namespace provider = score::crypto::daemon::provider;
namespace cert_provider = score::crypto::daemon::provider::cert_management;
namespace common = score::crypto::daemon::common;
using Error = common::DaemonErrorCode;

constexpr score::crypto::daemon::data_manager::ClientId kClient = 1ULL;  // uid 0
constexpr std::string_view kBackend = "TEST_BACKEND";

class FakeParser final : public cert_provider::ICertParser
{
  public:
    score::crypto::Expected<cert::CertObject::Sptr, Error> ParseCertificate(const std::uint8_t*,
                                                                            std::size_t,
                                                                            score::crypto::FormatType) override
    {
        return score::crypto::make_unexpected(Error::kUnsupportedOperation);
    }

    score::crypto::Expected<std::vector<cert::CertObject::Sptr>, Error>
    ParseCertificates(const std::uint8_t*, std::size_t, score::crypto::FormatType) override
    {
        return score::crypto::make_unexpected(Error::kUnsupportedOperation);
    }

    score::crypto::Expected<std::vector<std::uint8_t>, Error> EncodeCertificate(const cert::CertObject&,
                                                                                score::crypto::FormatType) override
    {
        return score::crypto::make_unexpected(Error::kUnsupportedOperation);
    }

    score::crypto::Expected<score::crypto::CrlMetadata, Error> ValidateCrl(const cert::CrlData&,
                                                                           const std::uint8_t*,
                                                                           std::size_t,
                                                                           score::crypto::FormatType) override
    {
        return score::crypto::make_unexpected(Error::kUnsupportedOperation);
    }
};

// In-memory slot backend. A read returns the content as it was when the read began; a hook set by the
// test runs once in the middle of the next read, so a write or invalidation can overlap it.
class FakeSlotHandler final : public cert::ICertSlotHandler
{
  public:
    FakeSlotHandler() : cert::ICertSlotHandler{cert::CertSlotConfig{}} {}

    score::crypto::Expected<cert::CertObject::Sptr, Error> LoadCertificate() override
    {
        ++certificate_reads;
        const auto read = certificate;
        RunHook(during_certificate_read);
        if (!read)
        {
            return score::crypto::make_unexpected(Error::kInvalidOperation);
        }
        return read;
    }

    score::crypto::Expected<score::crypto::CertificateSlotState, Error> GetSlotState() override
    {
        return certificate ? score::crypto::CertificateSlotState::kOccupied
                           : score::crypto::CertificateSlotState::kEmpty;
    }

    score::crypto::Expected<score::crypto::CertificateSlotInfo, Error> GetSlotInfo() override
    {
        return score::crypto::CertificateSlotInfo{};
    }

    score::crypto::Expected<bool, Error> HasCrl() override
    {
        return crl.has_value();
    }

    score::crypto::Expected<std::monostate, Error> StoreCertificate(const cert::CertObject& cert) override
    {
        if (fail_writes)
        {
            return score::crypto::make_unexpected(Error::kInternalError);
        }
        const auto bytes = cert.GetRawBytes();
        certificate = std::make_shared<cert::CertObject>(
            cert.GetChainMetadata(), std::vector<std::uint8_t>(bytes.begin(), bytes.end()), cert.GetFormat());
        return std::monostate{};
    }

    score::crypto::Expected<std::monostate, Error> ClearSlot() override
    {
        if (fail_writes)
        {
            return score::crypto::make_unexpected(Error::kInternalError);
        }
        certificate.reset();
        crl.reset();
        return std::monostate{};
    }

    score::crypto::Expected<std::monostate, Error> StoreCrl(const cert::CrlData& data) override
    {
        crl = data;
        return std::monostate{};
    }

    score::crypto::Expected<std::optional<cert::CrlData>, Error> LoadCrlData() override
    {
        ++crl_reads;
        const auto read = crl;
        RunHook(during_crl_read);
        return read;
    }

    cert::CertObject::Sptr certificate;
    std::optional<cert::CrlData> crl;
    bool fail_writes{false};
    std::function<void()> during_certificate_read;
    std::function<void()> during_crl_read;
    int certificate_reads{0};
    int crl_reads{0};

  private:
    static void RunHook(std::function<void()>& hook)
    {
        if (hook)
        {
            std::exchange(hook, nullptr)();
        }
    }
};

// Serves the parser and the slot backend named by the test slot.
class FakeProvider final : public provider::IProvider
{
  public:
    bool Initialize(const provider::ProviderInitContext& ctx) override
    {
        m_id = ctx.numeric_id;
        m_name = ctx.name;
        m_initialized = true;
        return true;
    }

    void Shutdown() override
    {
        m_initialized = false;
    }

    [[nodiscard]] bool IsInitialized() const override
    {
        return m_initialized;
    }

    common::ProviderId GetProviderId() const override
    {
        return m_id;
    }

    const common::ProviderName& GetProviderName() const override
    {
        return m_name;
    }

    [[nodiscard]] common::ProviderCapability GetProviderCapabilities() override
    {
        return common::ProviderCapability::kCertManagement;
    }

    std::shared_ptr<cert_provider::ICertParser> GetCertParser() override
    {
        return m_parser;
    }

    std::shared_ptr<cert::ICertSlotHandler> GetCertSlotHandler(const cert::CertSlotConfig&,
                                                               cert_provider::ICertParser::Sptr) override
    {
        return m_slot_handler;
    }

    std::shared_ptr<cert_provider::ICertParser> m_parser{std::make_shared<FakeParser>()};
    std::shared_ptr<FakeSlotHandler> m_slot_handler{std::make_shared<FakeSlotHandler>()};

  private:
    bool m_initialized{false};
    common::ProviderId m_id{0};
    common::ProviderName m_name;
};

cert::CertObject::Sptr MakeCertificate(std::string subject)
{
    cert::CertChainMetadata metadata;
    metadata.subject_canonical = subject;
    metadata.issuer_canonical = std::move(subject);
    return std::make_shared<cert::CertObject>(
        std::move(metadata), std::vector<std::uint8_t>{0x30U, 0x00U}, score::crypto::FormatType::kDer);
}

cert::CrlData MakeCrl()
{
    return cert::CrlData{std::vector<std::uint8_t>{0x30U, 0x00U}, score::crypto::FormatType::kDer, std::nullopt};
}

class CertSlotManagerTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        auto provider_manager =
            std::make_shared<provider::ProviderManager>(score::crypto::daemon::config::ProviderRoutingPolicy{});
        m_provider = std::make_shared<FakeProvider>();
        ASSERT_TRUE(provider_manager->RegisterProvider(
            std::string{kBackend}, m_provider, common::CryptoProviderType::SOFTWARE));
        ASSERT_TRUE(provider_manager->Initialize());

        cert::CertSlotConfig slot;
        slot.slot_name = "test/slot";
        slot.storage_backend = std::string{kBackend};
        slot.access_policy.allowed_write_uids = {0U};
        m_registry = std::make_shared<cert::CertSlotRegistry>();
        m_slot = m_registry->RegisterSlot(slot);
        m_manager = std::make_shared<cert::CertSlotManager>(
            m_registry, std::make_shared<cert::SlotHandlerFactory>(provider_manager));

        Backend().certificate = MakeCertificate("CN=initial");
    }

    FakeSlotHandler& Backend()
    {
        return *m_provider->m_slot_handler;
    }

    cert::CertificateRevision CurrentRevision()
    {
        cert::CertificateRevision revision{};
        EXPECT_TRUE(m_manager->LoadCertificate(m_slot, kClient, &revision).has_value());
        return revision;
    }

    std::shared_ptr<FakeProvider> m_provider;
    cert::CertSlotRegistry::Sptr m_registry;
    cert::CertSlotHandle m_slot;
    std::shared_ptr<cert::CertSlotManager> m_manager;
};

// A certificate read while a holder keeps it alive is served from the cache.
TEST_F(CertSlotManagerTest, LoadCertificate_WhileHeld_IsServedFromTheCache)
{
    const auto first = m_manager->LoadCertificate(m_slot, kClient);
    ASSERT_TRUE(first.has_value());
    const auto second = m_manager->LoadCertificate(m_slot, kClient);
    ASSERT_TRUE(second.has_value());

    EXPECT_EQ(first.value(), second.value());
    EXPECT_EQ(Backend().certificate_reads, 1);
}

// A certificate read that overlaps a cache invalidation is returned but not cached.
TEST_F(CertSlotManagerTest, LoadCertificate_InvalidationDuringTheRead_IsNotCached)
{
    Backend().during_certificate_read = [this] {
        m_manager->InvalidateSlotCaches(m_slot);
    };
    const auto first = m_manager->LoadCertificate(m_slot, kClient);
    ASSERT_TRUE(first.has_value());

    const auto second = m_manager->LoadCertificate(m_slot, kClient);
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(Backend().certificate_reads, 2);
}

// A cache invalidation without a write keeps the certificate revision, so a CRL validated before it is stored.
TEST_F(CertSlotManagerTest, InvalidateSlotCaches_WithoutWrite_KeepsTheCertificateRevision)
{
    const auto revision = CurrentRevision();
    m_manager->InvalidateSlotCaches(m_slot);

    EXPECT_EQ(CurrentRevision(), revision);
    EXPECT_TRUE(m_manager->StoreCrl(m_slot, kClient, MakeCrl(), revision).has_value());
}

// A certificate read that overlaps a certificate write is not cached, and a CRL validated against it is refused.
TEST_F(CertSlotManagerTest, LoadCertificate_WriteDuringTheRead_IsNotCachedAndItsRevisionIsRefused)
{
    const auto replacement = MakeCertificate("CN=replacement");
    Backend().during_certificate_read = [this, &replacement] {
        ASSERT_TRUE(m_manager->StoreCertificate(m_slot, kClient, *replacement).has_value());
    };
    cert::CertificateRevision read_revision{};
    const auto read = m_manager->LoadCertificate(m_slot, kClient, &read_revision);
    ASSERT_TRUE(read.has_value());
    EXPECT_EQ(read.value()->GetSubject(), "CN=initial");

    const auto stored = m_manager->StoreCrl(m_slot, kClient, MakeCrl(), read_revision);
    ASSERT_FALSE(stored.has_value());
    EXPECT_EQ(stored.error(), Error::kResourceBusy);

    const auto reread = m_manager->LoadCertificate(m_slot, kClient);
    ASSERT_TRUE(reread.has_value());
    EXPECT_EQ(reread.value()->GetSubject(), "CN=replacement");
    EXPECT_EQ(Backend().certificate_reads, 2);
}

// A failed certificate write advances the certificate revision, since it can have changed what is stored.
TEST_F(CertSlotManagerTest, StoreCertificate_Failed_AdvancesTheCertificateRevision)
{
    const auto revision = CurrentRevision();
    Backend().fail_writes = true;
    ASSERT_FALSE(m_manager->StoreCertificate(m_slot, kClient, *MakeCertificate("CN=replacement")).has_value());

    const auto stored = m_manager->StoreCrl(m_slot, kClient, MakeCrl(), revision);
    ASSERT_FALSE(stored.has_value());
    EXPECT_EQ(stored.error(), Error::kResourceBusy);
}

// Clearing the slot advances the certificate revision.
TEST_F(CertSlotManagerTest, ClearSlot_AdvancesTheCertificateRevision)
{
    const auto revision = CurrentRevision();
    ASSERT_TRUE(m_manager->ClearSlot(m_slot, kClient).has_value());
    Backend().certificate = MakeCertificate("CN=initial");

    EXPECT_NE(CurrentRevision(), revision);
}

// A CRL write leaves the certificate revision unchanged.
TEST_F(CertSlotManagerTest, StoreCrl_KeepsTheCertificateRevision)
{
    const auto revision = CurrentRevision();
    ASSERT_TRUE(m_manager->StoreCrl(m_slot, kClient, MakeCrl(), revision).has_value());

    EXPECT_EQ(CurrentRevision(), revision);
}

// A trust-store exclusive slot refuses every client write, although the client's UID is a writer of the slot.
// The refused writes do not reach the backend, report no possible content change and keep the revision.
TEST_F(CertSlotManagerTest, ClientWrites_ToTrustStoreExclusiveSlot_AreDeniedWhateverTheWriterUids)
{
    m_registry->SetTrustStoreExclusiveSlots({m_slot});
    Backend().crl = MakeCrl();
    const auto revision = CurrentRevision();

    bool content_may_have_changed{false};
    const auto stored =
        m_manager->StoreCertificate(m_slot, kClient, *MakeCertificate("CN=replacement"), &content_may_have_changed);
    ASSERT_FALSE(stored.has_value());
    EXPECT_EQ(stored.error(), Error::kAccessDenied);
    EXPECT_FALSE(content_may_have_changed);

    const auto cleared = m_manager->ClearSlot(m_slot, kClient, &content_may_have_changed);
    ASSERT_FALSE(cleared.has_value());
    EXPECT_EQ(cleared.error(), Error::kAccessDenied);
    EXPECT_FALSE(content_may_have_changed);

    const auto crl_stored = m_manager->StoreCrl(m_slot, kClient, MakeCrl(), revision, &content_may_have_changed);
    ASSERT_FALSE(crl_stored.has_value());
    EXPECT_EQ(crl_stored.error(), Error::kAccessDenied);
    EXPECT_FALSE(content_may_have_changed);

    const auto crl_cleared = m_manager->ClearCrl(m_slot, kClient, &content_may_have_changed);
    ASSERT_FALSE(crl_cleared.has_value());
    EXPECT_EQ(crl_cleared.error(), Error::kAccessDenied);
    EXPECT_FALSE(content_may_have_changed);

    ASSERT_NE(Backend().certificate, nullptr);
    EXPECT_EQ(Backend().certificate->GetSubject(), "CN=initial");
    EXPECT_TRUE(Backend().crl.has_value());
    EXPECT_EQ(CurrentRevision(), revision);
}

// Reads of a trust-store exclusive slot stay open to clients.
TEST_F(CertSlotManagerTest, ClientReads_OfTrustStoreExclusiveSlot_AreAllowed)
{
    m_registry->SetTrustStoreExclusiveSlots({m_slot});

    const auto read = m_manager->LoadCertificate(m_slot, kClient);
    ASSERT_TRUE(read.has_value());
    EXPECT_EQ(read.value()->GetSubject(), "CN=initial");
    EXPECT_TRUE(m_manager->GetSlotInfo(m_slot, kClient).has_value());
}

// The trust store still writes its exclusive slot, through the trust-store seam.
TEST_F(CertSlotManagerTest, TrustStoreSeam_WritesTrustStoreExclusiveSlot)
{
    m_registry->SetTrustStoreExclusiveSlots({m_slot});

    const auto handler = m_manager->GetTrustStoreCertSlotHandler(m_slot);
    ASSERT_TRUE(handler.has_value());
    ASSERT_TRUE(handler.value()->StoreCertificate(*MakeCertificate("CN=trust-store")).has_value());

    ASSERT_NE(Backend().certificate, nullptr);
    EXPECT_EQ(Backend().certificate->GetSubject(), "CN=trust-store");
}

// Each call replaces the exclusive slots of the previous one, and invalid handles are ignored.
TEST_F(CertSlotManagerTest, SetTrustStoreExclusiveSlots_ReplacesThePreviousSet)
{
    m_registry->SetTrustStoreExclusiveSlots({m_slot, cert::CertSlotHandle{}});
    EXPECT_TRUE(m_registry->IsTrustStoreExclusiveSlot(m_slot));
    EXPECT_FALSE(m_registry->IsTrustStoreExclusiveSlot(cert::CertSlotHandle{}));

    m_registry->SetTrustStoreExclusiveSlots({});
    EXPECT_FALSE(m_registry->IsTrustStoreExclusiveSlot(m_slot));
    EXPECT_TRUE(m_manager->StoreCertificate(m_slot, kClient, *MakeCertificate("CN=replacement")).has_value());
}

// A CRL read that overlaps a CRL cache invalidation is returned but not cached.
TEST_F(CertSlotManagerTest, LoadCrlData_InvalidationDuringTheRead_IsNotCached)
{
    Backend().crl = MakeCrl();
    Backend().during_crl_read = [this] {
        m_manager->InvalidateCrl(m_slot);
    };
    const auto first = m_manager->LoadCrlData(m_slot, kClient);
    ASSERT_TRUE(first.has_value());
    ASSERT_NE(first.value(), nullptr);

    const auto second = m_manager->LoadCrlData(m_slot, kClient);
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(Backend().crl_reads, 2);
}

}  // namespace
