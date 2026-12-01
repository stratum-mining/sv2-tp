#include <boost/test/unit_test.hpp>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <interfaces/init.h>
#include <interfaces/mining.h>
#include <ipc/exception.h>
#include <sv2/block_options.h>
#include <sv2/messages.h>
#include <test/sv2_test_setup.h>
#include <test/util/net.h>
#include <util/sock.h>
#include <util/strencodings.h>
// Synchronization primitives (Mutex/LOCK)
#include <sync.h>
// Additional headers for mocks and scripts
#include <script/script.h>

// Test harness and mocks
#include <test/sv2_mock_mining.h>
#include <test/sv2_tp_tester.h>

#include <algorithm>
#include <exception>
#include <future>
#include <limits>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <type_traits>

// For verbose debugging use:
// build/src/test/test_sv2 --run_test=sv2_template_provider_tests --log_level=all -- -debug=sv2 -loglevel=sv2:trace | grep -v disabled

BOOST_FIXTURE_TEST_SUITE(sv2_template_provider_tests, Sv2BasicTestingSetup)

BOOST_AUTO_TEST_CASE(block_reserved_weight_floor)
{
    node::BlockCreateOptions options{};
    // Guard against regressions where the reserved weight floor is treated as a cap.
    options.block_reserved_weight = 1800;
    options.block_reserved_weight = std::max(node::MIN_BLOCK_RESERVED_WEIGHT, options.block_reserved_weight);
    BOOST_REQUIRE_EQUAL(options.block_reserved_weight, node::MIN_BLOCK_RESERVED_WEIGHT);
}

// The largest coinbase output size whose reserved weight still fits in a block.
static_assert(node::ReservedWeightForCoinbaseOutputs(999'608) == MAX_BLOCK_WEIGHT);
static_assert(node::ReservedWeightForCoinbaseOutputs(std::numeric_limits<uint32_t>::max()) > MAX_BLOCK_WEIGHT);

BOOST_AUTO_TEST_CASE(multiple_template_pair_trigger)
{
    TPTester tester{};

    tester.handshake();
    tester.SendSetupConnection();

    // No template is cached until the initial creation returns.
    tester.m_mining_control->PauseCreate(true);
    tester.SendCoinbaseOutputConstraints();
    BOOST_REQUIRE(tester.m_mining_control->WaitForCreateCalls(1));
    BOOST_CHECK_EQUAL(tester.GetBlockTemplateCount(), 0);
    tester.m_mining_control->PauseCreate(false);
    tester.ReceiveTemplatePair();

    BOOST_REQUIRE(tester.m_mining_control->WaitForWaitNext());

    // Repeating the constraints triggers a second creation, while the first
    // template remains cached until the new one is ready.
    tester.m_mining_control->PauseCreate(true);
    tester.SendCoinbaseOutputConstraints();
    BOOST_REQUIRE(tester.m_mining_control->WaitForCreateCalls(2));
    BOOST_CHECK_EQUAL(tester.GetBlockTemplateCount(), 1);
    tester.m_mining_control->PauseCreate(false);
    tester.ReceiveTemplatePair();
    BOOST_CHECK_EQUAL(tester.GetBlockTemplateCount(), 2);
    tester.m_mining_control->Shutdown();
}

BOOST_AUTO_TEST_CASE(client_tests)
{
    TPTester tester{};

    tester.handshake();

    // After the handshake the client must send a SetupConnection message to the
    // Template Provider.
    BOOST_TEST_MESSAGE("Handshake done, send SetupConnectionMsg");
    tester.SendSetupConnection();

    // There should be no block templates before any client gave us their coinbase
    // output data size:
    BOOST_REQUIRE(tester.GetBlockTemplateCount() == 0);

    tester.SendCoinbaseOutputConstraints();
    BOOST_TEST_MESSAGE("The reply should be NewTemplate and SetNewPrevHash");
    tester.ReceiveTemplatePair();

    const size_t expected_new_template = SV2_HEADER_ENCRYPTED_SIZE + TPTester::SV2_NEW_TEMPLATE_MSG_SIZE + Poly1305::TAGLEN;

    // There should now be one template
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 1);
    uint64_t seq_after_first = tester.m_mining_control->GetTemplateSeq();
    BOOST_TEST_MESSAGE("Template sequence after first NewTemplate: " << seq_after_first);
    BOOST_REQUIRE(seq_after_first >= 1);

    // Move mock time
    // If the mempool doesn't change, no new template is generated.
    SetMockTime(GetMockTime() + std::chrono::seconds{10});
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 1);

    // Simulate a fee increase by having the mock mining return a template with a tx
    std::vector<CTransactionRef> high_fee_txs{MakeDummyTx()};
    tester.m_mining_control->TriggerFeeIncrease(high_fee_txs);

    // Move mock time
    SetMockTime(GetMockTime() + std::chrono::seconds{tester.m_tp_options.template_interval});

    // Wait for a new template sequence instead of sleeping
    BOOST_REQUIRE(tester.m_mining_control->WaitForTemplateSeq(seq_after_first + 1));

    // Expect our peer to receive a NewTemplate message (prevhash unchanged)
    BOOST_TEST_MESSAGE("Receive NewTemplate (fee increase)");
    // One NewTemplate follows: header + payload + payload tag
    size_t bytes_fee_nt = tester.PeerReceiveBytes();
    BOOST_REQUIRE_EQUAL(bytes_fee_nt, expected_new_template);

    // Get the latest template id
    uint64_t template_id = 0;
    {
        LOCK(tester.m_tp->m_tp_mutex);
        for (auto& t : tester.m_tp->GetBlockTemplates()) {
            if (t.first > template_id) {
                template_id = t.first;
            }
        }
    }

    BOOST_REQUIRE_EQUAL(template_id, 2);
    uint64_t seq_after_fee_nt = tester.m_mining_control->GetTemplateSeq();
    BOOST_REQUIRE(seq_after_fee_nt >= seq_after_first);

    UninterruptibleSleep(std::chrono::milliseconds{200});

    // Have the peer send us RequestTransactionData
    // We should reply with RequestTransactionData.Success
    node::Sv2NetHeader req_tx_data_header{node::Sv2MsgType::REQUEST_TRANSACTION_DATA, 8};
    DataStream ss;
    ss << template_id;
    std::vector<unsigned char> template_id_bytes;
    template_id_bytes.resize(8);
    ss >> MakeWritableByteSpan(template_id_bytes);

    node::Sv2NetMsg request_transaction_data_msg{req_tx_data_header.m_msg_type, std::move(template_id_bytes)};
    tester.receiveMessage(request_transaction_data_msg);
    BOOST_TEST_MESSAGE("Receive RequestTransactionData.Success");
    // RequestTransactionData.Success on-wire size derived from constants and actual tx size
    constexpr size_t SV2_RTD_SUCCESS_PREFIX = 8 /*template_id*/ + 2 /*excess len*/ + 2 /*tx_count=1*/;
    constexpr size_t SV2_U24_LEN = 3; // u24 length per tx
    {
        // Serialize the same deterministic dummy transaction to get exact size
        const CTransactionRef tx_ref = MakeDummyTx();
        DataStream ss_tx{};
        ss_tx << TX_WITH_WITNESS(*tx_ref);
        const size_t tx_size = ss_tx.size();

        const size_t rtd_payload = SV2_RTD_SUCCESS_PREFIX + SV2_U24_LEN + tx_size;
        const size_t expected_rtd_onwire = SV2_HEADER_ENCRYPTED_SIZE + rtd_payload + Poly1305::TAGLEN;
        size_t bytes_req_success = tester.PeerReceiveBytes();
        BOOST_REQUIRE_EQUAL(bytes_req_success, expected_rtd_onwire);
    }
    // Simulate another fee increase (RBF-like) with a different tx
    std::vector<CTransactionRef> higher_fee_txs{MakeDummyTx()};
    tester.m_mining_control->TriggerFeeIncrease(higher_fee_txs);

    // Move mock time
    SetMockTime(GetMockTime() + std::chrono::seconds{tester.m_tp_options.template_interval});

    // Briefly wait for the timer in ThreadSv2Handler and block creation
    // Wait for sequence to advance again (second fee increase)
    BOOST_REQUIRE(tester.m_mining_control->WaitForTemplateSeq(seq_after_fee_nt + 1));

    // Expect our peer to receive a NewTemplate message
    size_t bytes_second_nt = tester.PeerReceiveBytes();
    BOOST_REQUIRE_EQUAL(bytes_second_nt, expected_new_template);

    // Check that there's a new template
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 3);
    uint64_t seq_after_second_nt = tester.m_mining_control->GetTemplateSeq();
    BOOST_REQUIRE(seq_after_second_nt >= seq_after_fee_nt);

    // Have the peer send us RequestTransactionData for the old template
    // We should reply with RequestTransactionData.Success, and the original
    // (replaced) transaction
    tester.receiveMessage(request_transaction_data_msg);
    // Old template RequestTransactionData.Success again
    size_t request_transaction_data_success_bytes;
    {
        const CTransactionRef tx_ref = MakeDummyTx();
        DataStream ss_tx{};
        ss_tx << TX_WITH_WITNESS(*tx_ref);
        const size_t tx_size = ss_tx.size();
        const size_t rtd_payload = SV2_RTD_SUCCESS_PREFIX + SV2_U24_LEN + tx_size;
        request_transaction_data_success_bytes = SV2_HEADER_ENCRYPTED_SIZE + rtd_payload + Poly1305::TAGLEN;
        size_t bytes_req_success2 = tester.PeerReceiveBytes();
        BOOST_REQUIRE_EQUAL(bytes_req_success2, request_transaction_data_success_bytes);
    }

    BOOST_TEST_MESSAGE("Create a new block (new tip)");
    tester.m_mining_control->TriggerNewTip();

    // Wait for template emission due to new tip
    BOOST_REQUIRE(tester.m_mining_control->WaitForTemplateSeq(seq_after_second_nt + 1));

    // We should send out another NewTemplate and SetNewPrevHash (two messages)
    tester.ReceiveTemplatePair();
    // The SetNewPrevHash message is redundant
    // TODO: don't send it?
    // Background: in the future we want to send an empty or optimistic template
    //             before a block is found, so ASIC's can preload it. We would
    //             then immedidately send a SetNewPrevHash message when there's
    //             a new block, and construct a better template _after_ that.

    // Templates are briefly preserved
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 4);
    uint64_t seq_after_tip_pair = tester.m_mining_control->GetTemplateSeq();
    BOOST_REQUIRE(seq_after_tip_pair >= seq_after_second_nt);

    BOOST_TEST_MESSAGE("Briefly provide transactions for stale templates");
    tester.receiveMessage(request_transaction_data_msg);
    size_t bytes_received = tester.PeerReceiveBytes();
    BOOST_REQUIRE_EQUAL(bytes_received, request_transaction_data_success_bytes);

    // And briefly allow SubmitSolution
    // TODO

    BOOST_TEST_MESSAGE("Until after some time");
    SetMockTime(GetMockTime() + std::chrono::seconds{15});
    UninterruptibleSleep(std::chrono::milliseconds{1100});
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 1);

    tester.receiveMessage(request_transaction_data_msg);
    // RequestTransactionData.Error (just check that the size is different)
    BOOST_REQUIRE(tester.PeerReceiveBytes() != request_transaction_data_success_bytes);

    // Interrupt waitNext()
    tester.m_mining_control->Shutdown();
}

// The node version is determined when the template provider starts.
BOOST_AUTO_TEST_CASE(node_version_detection)
{
    {
        TPTester tester{Sv2TemplateProviderOptions{.is_test = true}, MockNodeVersion::V32};
        BOOST_CHECK_EQUAL(tester.m_tp->GetNodeVersion(), NODE_VERSION_32_00);
        tester.m_mining_control->Shutdown();
    }
    {
        BOOST_TEST_MESSAGE("Simulate a Bitcoin Core v31 node");
        TPTester tester{Sv2TemplateProviderOptions{.is_test = true}, MockNodeVersion::V31};
        BOOST_CHECK_EQUAL(tester.m_tp->GetNodeVersion(), NODE_VERSION_31_0);
        tester.m_mining_control->Shutdown();
    }
}

BOOST_AUTO_TEST_CASE(node_version_detection_propagates_errors)
{
    struct FailingMining : MockMining {
        using MockMining::MockMining;
        std::exception_ptr error;
        std::vector<CTransactionRef> getTransactionsByTxID(const std::vector<Txid>&) override
        {
            std::rethrow_exception(error);
        }
    };

    const auto check_error = [](const auto& error) {
        FailingMining mining{std::make_shared<MockState>()};
        mining.error = std::make_exception_ptr(error);
        Sv2TemplateProvider tp{mining};
        BOOST_CHECK_EXCEPTION((void)tp.Start(Sv2TemplateProviderOptions{.is_test = true}), std::decay_t<decltype(error)>, [&error](const auto& e) {
            return std::string{e.what()} == error.what();
        });
    };

    check_error(ipc::Exception{"IPC client method call interrupted by disconnect."});
    check_error(ipc::Exception{"kj::Exception: remote exception: getTransactionsByTxID failed"});
    // The diagnostic alone is insufficient without the IPC exception type.
    check_error(std::runtime_error{"Method not implemented."});
}

// Solutions are submitted with the current submitSolution() method, unless the
// node only has the deprecated one, as is the case for Bitcoin Core v31.
BOOST_AUTO_TEST_CASE(submit_solution_interface_version)
{
    const struct {
        MockNodeVersion version;
        const char* description;
        int expected_calls;      // calls to submitSolution()
        int expected_old7_calls; // calls to submitSolutionOld7()
    } cases[]{
        {MockNodeVersion::V32, "Simulate a Bitcoin Core v32 node", 1, 0},
        {MockNodeVersion::V31, "Simulate a Bitcoin Core v31 node", 0, 1},
    };

    for (const auto& test_case : cases) {
        BOOST_TEST_MESSAGE(test_case.description);
        TPTester tester{Sv2TemplateProviderOptions{.is_test = true}, test_case.version};

        tester.handshake();
        tester.SendSetupConnection();
        tester.SendCoinbaseOutputConstraints();
        tester.ReceiveTemplatePair();

        node::Sv2SubmitSolutionMsg solution;
        solution.m_template_id = 1;
        solution.m_version = 1;
        solution.m_ntime = 0;
        solution.m_nonce = 0;
        solution.m_coinbase_tx = CMutableTransaction{*MakeDummyTx()};

        tester.m_tp->SubmitSolution(solution);

        BOOST_CHECK_EQUAL(tester.m_state->submit_solution_calls.load(), test_case.expected_calls);
        BOOST_CHECK_EQUAL(tester.m_state->submit_solution_old7_calls.load(), test_case.expected_old7_calls);

        // Let the sv2-saveblk thread finish, it uses the IPC connection.
        UninterruptibleSleep(std::chrono::milliseconds{1000});

        tester.m_mining_control->Shutdown();
    }
}

// After a tip change, every connected client must receive NewTemplate
// (future_template=true) followed by the matching SetNewPrevHash — not just
// the client whose handler processes the new tip first.
// Regression test for https://github.com/stratum-mining/sv2-tp/issues/111
BOOST_AUTO_TEST_CASE(two_clients_receive_set_new_prev_hash)
{
    TPTester tester{};

    // Connect two clients; each gets an initial NewTemplate + SetNewPrevHash.
    for (size_t peer_id = 0; peer_id < 2; ++peer_id) {
        tester.handshake(peer_id);
        tester.SendSetupConnection(peer_id);
        tester.SendCoinbaseOutputConstraints(peer_id);
        tester.ReceiveTemplatePair(peer_id);
    }

    // Wait until both client handler threads are waiting for template updates.
    BOOST_REQUIRE(tester.m_mining_control->WaitForWaitNext(/*min_waiters=*/2));

    uint64_t seq = tester.m_mining_control->GetTemplateSeq();

    BOOST_TEST_MESSAGE("Create a new block (new tip)");
    tester.m_mining_control->TriggerNewTip();

    // Both handlers must build a template for the new tip...
    BOOST_REQUIRE(tester.m_mining_control->WaitForTemplateSeq(seq + 2));

    // ...and both clients must receive NewTemplate + SetNewPrevHash.
    tester.ReceiveTemplatePair(0);
    tester.ReceiveTemplatePair(1);

    tester.m_mining_control->Shutdown();
}

// Regression test for https://github.com/stratum-mining/sv2-tp/issues/129.
// Concurrent handlers must send the ID allocated to their own cached template.
BOOST_AUTO_TEST_CASE(multiple_clients_receive_own_template_id)
{
    TPTester tester{};
    constexpr size_t NUM_CLIENTS{6};
    std::set<uint64_t> template_ids;

    const auto receive_and_check = [&](size_t peer_id) {
        const uint64_t template_id{tester.ReceiveTemplatePair(peer_id)};
        BOOST_REQUIRE_MESSAGE(template_ids.insert(template_id).second, "Clients received a duplicate template ID");

        const uint256 tip{WITH_LOCK(tester.m_state->m, return tester.m_state->chain.prev_hash;)};
        LOCK(tester.m_tp->m_tp_mutex);
        const auto& templates{tester.m_tp->GetBlockTemplates()};
        const auto cached{templates.find(template_id)};
        BOOST_REQUIRE_MESSAGE(cached != templates.end(), "Received template ID is not cached");
        BOOST_REQUIRE(cached->second.first == tip);
    };

    for (size_t peer_id = 0; peer_id < NUM_CLIENTS; ++peer_id) {
        tester.handshake(peer_id);
        tester.SendSetupConnection(peer_id);
        tester.SendCoinbaseOutputConstraints(peer_id);
        receive_and_check(peer_id);
    }

    // Exercise repeated tip changes, when all handlers build templates together.
    for (int tip = 0; tip < 10; ++tip) {
        BOOST_REQUIRE(tester.m_mining_control->WaitForWaitNext(NUM_CLIENTS));
        const uint64_t seq{tester.m_mining_control->GetTemplateSeq()};
        tester.m_mining_control->TriggerNewTip();
        BOOST_REQUIRE(tester.m_mining_control->WaitForTemplateSeq(seq + NUM_CLIENTS));
        for (size_t peer_id = 0; peer_id < NUM_CLIENTS; ++peer_id) {
            receive_and_check(peer_id);
        }
    }

    tester.m_mining_control->Shutdown();
}

// Test fee-based rate limiting timer (-templateinterval flag).
// Uses is_test=false to exercise actual timer logic.
BOOST_AUTO_TEST_CASE(fee_timer_blocking_test)
{
    // Use real wall-clock time instead of mock time
    SetMockTime(std::chrono::seconds{0});

    Sv2TemplateProviderOptions opts;
    opts.is_test = false;
    opts.template_interval = std::chrono::seconds{2};
    TPTester tester{opts};

    tester.handshake();
    tester.SendSetupConnection();
    tester.SendCoinbaseOutputConstraints();
    tester.ReceiveTemplatePair();

    const size_t expected_new_template = SV2_HEADER_ENCRYPTED_SIZE + TPTester::SV2_NEW_TEMPLATE_MSG_SIZE + Poly1305::TAGLEN;

    uint64_t seq = tester.m_mining_control->GetTemplateSeq();

    // Trigger a fee increase immediately after template; timer should block it
    BOOST_TEST_MESSAGE("Trigger fee increase while timer is blocking");
    std::vector<CTransactionRef> blocked_fee_txs{MakeDummyTx()};
    tester.m_mining_control->TriggerFeeIncrease(blocked_fee_txs);

    bool got_template = tester.m_mining_control->WaitForTemplateSeq(seq + 1, std::chrono::milliseconds{2500});
    BOOST_REQUIRE_MESSAGE(!got_template, "Fee increase should be blocked when timer hasn't fired");
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 1);

    // After template_interval (2s), the timer should allow fee checks
    BOOST_TEST_MESSAGE("Trigger fee increase after timer fires");
    std::vector<CTransactionRef> allowed_fee_txs{MakeDummyTx()};
    tester.m_mining_control->TriggerFeeIncrease(allowed_fee_txs);

    got_template = tester.m_mining_control->WaitForTemplateSeq(seq + 1, std::chrono::milliseconds{3000});
    BOOST_REQUIRE_MESSAGE(got_template, "Fee increase should be allowed after timer fires");

    size_t bytes_nt = tester.PeerReceiveBytes();
    BOOST_REQUIRE_EQUAL(bytes_nt, expected_new_template);
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 2);

    tester.m_mining_control->Shutdown();
}

// New tips must always produce a template, even when the fee timer is blocking.
BOOST_AUTO_TEST_CASE(new_tip_bypasses_fee_timer_test)
{
    SetMockTime(std::chrono::seconds{0});

    Sv2TemplateProviderOptions opts;
    opts.is_test = false;
    opts.template_interval = std::chrono::seconds{10};
    TPTester tester{opts};

    tester.handshake();
    tester.SendSetupConnection();
    tester.SendCoinbaseOutputConstraints();
    tester.ReceiveTemplatePair();

    uint64_t seq = tester.m_mining_control->GetTemplateSeq();

    // Timer just reset (10s interval). A new tip should still produce a
    // template immediately, bypassing the fee timer.
    BOOST_TEST_MESSAGE("Trigger new tip while fee timer is blocking");
    tester.m_mining_control->TriggerNewTip();

    bool got_template = tester.m_mining_control->WaitForTemplateSeq(seq + 1, std::chrono::milliseconds{3000});
    BOOST_REQUIRE_MESSAGE(got_template, "New tip should bypass fee timer and produce a template");
    tester.ReceiveTemplatePair();
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 2);

    tester.m_mining_control->Shutdown();
}

// The network layer forwards SubmitSolution even when the client skipped
// CoinbaseOutputConstraints, because dropping a solution could cost a block.
// Make sure that's safe: without a template to match, the template provider
// ignores the solution.
BOOST_AUTO_TEST_CASE(submit_solution_without_template)
{
    Sv2LogCapture logs;
    TPTester tester{};

    tester.handshake();
    tester.SendSetupConnection();
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 0);

    node::Sv2NetMsg solution{TestSubmitSolutionMsg()};
    tester.receiveMessage(solution);
    BOOST_REQUIRE(logs.WaitFor("Received SubmitSolution before SetupConnection and CoinbaseOutputConstraints"));
    BOOST_REQUIRE(logs.WaitFor("Template with id=2 is no longer in cache"));
}

//! A deterministic transaction that differs from MakeDummyTx().
static CTransactionRef MakeOtherDummyTx()
{
    CMutableTransaction mtx{*MakeDummyTx()};
    mtx.vout[0].nValue = 2 * COIN;
    return MakeTransactionRef(mtx);
}

//! Receive ProvideMissingTransactions and return its request id and positions.
static std::pair<uint32_t, std::vector<uint16_t>> ReceiveProvideMissingTransactions(TPTester& tester, size_t peer_id = 0)
{
    Sv2NetMsg msg{node::Sv2MsgType::PROVIDE_MISSING_TRANSACTIONS, {}};
    tester.PeerReceiveBytes(peer_id, &msg);
    BOOST_REQUIRE(msg.m_msg_type == node::Sv2MsgType::PROVIDE_MISSING_TRANSACTIONS);
    DataStream ss{msg.m_msg};
    uint32_t request_id;
    uint16_t count;
    ss >> request_id >> count;
    std::vector<uint16_t> positions(count);
    for (uint16_t& position : positions) ss >> position;
    BOOST_CHECK(ss.empty());
    return {request_id, positions};
}

struct ProposeTemplateSuccess {
    uint32_t request_id;
    uint64_t template_id;
    uint256 prev_hash;
    uint64_t fees;
};

//! Receive ProposeTemplate.Success.
static ProposeTemplateSuccess ReceiveProposeTemplateSuccess(TPTester& tester, size_t peer_id = 0)
{
    Sv2NetMsg msg{node::Sv2MsgType::PROPOSE_TEMPLATE_SUCCESS, {}};
    // request_id, template_id, prev_hash, fees
    BOOST_REQUIRE_EQUAL(tester.PeerReceiveBytes(peer_id, &msg), SV2_HEADER_ENCRYPTED_SIZE + 4 + 8 + 32 + 8 + Poly1305::TAGLEN);
    BOOST_REQUIRE(msg.m_msg_type == node::Sv2MsgType::PROPOSE_TEMPLATE_SUCCESS);
    DataStream ss{msg.m_msg};
    ProposeTemplateSuccess success;
    ss >> success.request_id >> success.template_id >> success.prev_hash >> success.fees;
    BOOST_CHECK(ss.empty());
    return success;
}

//! Receive ProposeTemplate.Error, check its request id and code and return the details.
static std::string ExpectProposeTemplateError(TPTester& tester, uint32_t request_id, const std::string& code, size_t peer_id = 0)
{
    Sv2NetMsg msg{node::Sv2MsgType::PROPOSE_TEMPLATE_ERROR, {}};
    tester.PeerReceiveBytes(peer_id, &msg);
    BOOST_REQUIRE(msg.m_msg_type == node::Sv2MsgType::PROPOSE_TEMPLATE_ERROR);
    DataStream ss{msg.m_msg};
    uint32_t received_request_id;
    std::string received_code;
    std::vector<uint8_t> details;
    ss >> received_request_id >> Using<node::Sv2Bytes255Formatter>(received_code) >> Using<node::Sv2Bytes64KFormatter>(details);
    BOOST_CHECK_EQUAL(received_request_id, request_id);
    BOOST_CHECK_EQUAL(received_code, code);
    BOOST_CHECK(ss.empty());
    return std::string{details.begin(), details.end()};
}

//! Send ProposeTemplate for TestProposeTemplateCoinbase() and the given wtxids.
static void SendProposeTemplate(TPTester& tester, uint32_t request_id, const std::vector<Wtxid>& wtxids, size_t peer_id = 0)
{
    node::Sv2NetMsg msg{TestProposeTemplateMsg(request_id, wtxids)};
    tester.receiveMessage(msg, peer_id);
}

//! Send ProvideMissingTransactions.Success with the given transactions.
static void SendProvideMissingTransactions(TPTester& tester, uint32_t request_id, const std::vector<CTransactionRef>& txs, size_t peer_id = 0)
{
    node::Sv2NetMsg msg{TestProvideMissingTransactionsMsg(request_id, txs)};
    tester.receiveMessage(msg, peer_id);
}

// A Job Declarator Server validates a custom job through ProposeTemplate,
// supplies the transactions the node lacks, and later submits a solution by
// template id.
BOOST_AUTO_TEST_CASE(propose_template)
{
    TPTester tester{};
    tester.handshake();
    tester.SendSetupConnection(/*peer_id=*/0, node::REQUIRES_JOB_VALIDATION);

    // The node has one of the two declared transactions in its mempool.
    const CTransactionRef known{MakeDummyTx()};
    const CTransactionRef unknown{MakeOtherDummyTx()};
    WITH_LOCK(tester.m_state->m, tester.m_state->txs = {known});
    const std::vector<Wtxid> wtxids{known->GetWitnessHash(), unknown->GetWitnessHash()};

    BOOST_TEST_MESSAGE("The transaction the node lacks is requested by position");
    SendProposeTemplate(tester, /*request_id=*/7, wtxids);
    {
        const auto [request_id, positions]{ReceiveProvideMissingTransactions(tester)};
        BOOST_CHECK_EQUAL(request_id, 7);
        BOOST_REQUIRE_EQUAL(positions.size(), 1);
        BOOST_CHECK_EQUAL(positions[0], 1);
    }
    BOOST_CHECK_EQUAL(tester.GetBlockTemplateCount(), 0);

    BOOST_TEST_MESSAGE("A pending request id can't be reused");
    SendProposeTemplate(tester, /*request_id=*/7, wtxids);
    ExpectProposeTemplateError(tester, 7, "duplicate-request-id");

    BOOST_TEST_MESSAGE("Transactions for a request we don't know are refused");
    SendProvideMissingTransactions(tester, /*request_id=*/8, {unknown});
    ExpectProposeTemplateError(tester, 8, "unknown-request-id");

    BOOST_TEST_MESSAGE("Each supplied transaction must be at a requested position");
    SendProvideMissingTransactions(tester, /*request_id=*/7, {known});
    BOOST_CHECK_EQUAL(ExpectProposeTemplateError(tester, 7, "bad-missing-tx"), "transaction was not requested");
    // The error ended the request, so the id is free again.
    SendProposeTemplate(tester, /*request_id=*/7, wtxids);
    ReceiveProvideMissingTransactions(tester);
    const CTransactionRef stranger{[] {
        CMutableTransaction mtx{*MakeDummyTx()};
        mtx.vout[0].nValue = 3 * COIN;
        return MakeTransactionRef(mtx);
    }()};
    SendProvideMissingTransactions(tester, /*request_id=*/7, {stranger});
    BOOST_CHECK_EQUAL(ExpectProposeTemplateError(tester, 7, "bad-missing-tx"), "transaction was not requested");
    SendProposeTemplate(tester, /*request_id=*/7, wtxids);
    ReceiveProvideMissingTransactions(tester);
    SendProvideMissingTransactions(tester, /*request_id=*/7, {});
    BOOST_CHECK_EQUAL(ExpectProposeTemplateError(tester, 7, "bad-missing-tx"), "1 requested transactions not provided");
    BOOST_CHECK_EQUAL(tester.m_mining_control->GetCreateWeights().size(), 0);

    BOOST_TEST_MESSAGE("With the transaction supplied the block is checked and tracked");
    SendProposeTemplate(tester, /*request_id=*/7, wtxids);
    ReceiveProvideMissingTransactions(tester);
    SendProvideMissingTransactions(tester, /*request_id=*/7, {unknown});
    const ProposeTemplateSuccess success{ReceiveProposeTemplateSuccess(tester)};
    BOOST_CHECK_EQUAL(success.request_id, 7);
    BOOST_CHECK_EQUAL(success.template_id, 1);
    BOOST_CHECK(success.prev_hash == uint256{}); // the mock chain's tip
    BOOST_CHECK_EQUAL(success.fees, 0); // unknown until the mining interface exposes it
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 1);
    {
        LOCK(tester.m_tp->m_tp_mutex);
        const CBlock block{tester.m_tp->GetBlockTemplates().at(success.template_id).second->getBlock()};
        BOOST_REQUIRE_EQUAL(block.vtx.size(), 3);
        BOOST_CHECK(block.vtx[1]->GetWitnessHash() == known->GetWitnessHash());
        BOOST_CHECK(block.vtx[2]->GetWitnessHash() == unknown->GetWitnessHash());
    }

    BOOST_TEST_MESSAGE("Its transactions can be requested like for any template");
    {
        DataStream ss{};
        ss << success.template_id;
        std::vector<uint8_t> template_id_bytes(8);
        ss >> MakeWritableByteSpan(template_id_bytes);
        node::Sv2NetMsg request{node::Sv2MsgType::REQUEST_TRANSACTION_DATA, std::move(template_id_bytes)};
        tester.receiveMessage(request);
        Sv2NetMsg reply{node::Sv2MsgType::REQUEST_TRANSACTION_DATA_SUCCESS, {}};
        tester.PeerReceiveBytes(0, &reply);
        BOOST_REQUIRE(reply.m_msg_type == node::Sv2MsgType::REQUEST_TRANSACTION_DATA_SUCCESS);
        DataStream reply_stream{reply.m_msg};
        uint64_t template_id;
        reply_stream >> template_id;
        BOOST_CHECK_EQUAL(template_id, success.template_id);
        // No excess data is defined, as for any other template.
        std::vector<uint8_t> excess_data;
        reply_stream >> Using<node::Sv2Bytes64KFormatter>(excess_data);
        BOOST_CHECK(excess_data.empty());
        uint16_t tx_count;
        reply_stream >> tx_count;
        BOOST_CHECK_EQUAL(tx_count, 2);
    }

    BOOST_TEST_MESSAGE("Its solution is submitted as a complete block with the miner's extranonce");
    CMutableTransaction solved_coinbase{TestProposeTemplateCoinbase()};
    solved_coinbase.vin[0].scriptSig = CScript() << 17 << std::vector<unsigned char>(8, 0x42);
    {
        // Over the wire, where the B0_64K coinbase_tx is checked against its length.
        DataStream tx_stream{};
        tx_stream << TX_WITH_WITNESS(solved_coinbase);
        DataStream ss{};
        ss << success.template_id << uint32_t{0x20000000} << uint32_t{1} << uint32_t{2}
           << Using<node::Sv2Bytes64KFormatter>(tx_stream);
        std::vector<uint8_t> bytes(ss.size());
        ss >> MakeWritableByteSpan(bytes);
        node::Sv2NetMsg msg{node::Sv2MsgType::SUBMIT_SOLUTION, std::move(bytes)};
        tester.receiveMessage(msg);
    }
    // The client handler thread processes the message, and nothing is sent back.
    for (int i{0}; i < 300 && tester.m_state->submit_block_calls.load() == 0; ++i) {
        UninterruptibleSleep(std::chrono::milliseconds{10});
    }
    BOOST_CHECK_EQUAL(tester.m_state->submit_block_calls.load(), 1);
    BOOST_CHECK_EQUAL(tester.m_state->submit_solution_calls.load(), 0);
    const CBlock submitted{tester.m_mining_control->GetSubmittedBlock()};
    BOOST_REQUIRE_EQUAL(submitted.vtx.size(), 3);
    BOOST_CHECK(submitted.vtx[0]->GetWitnessHash() == CTransaction{solved_coinbase}.GetWitnessHash());
    BOOST_CHECK(submitted.hashMerkleRoot == BlockMerkleRoot(submitted));
    BOOST_CHECK_EQUAL(submitted.nVersion, 0x20000000);
    BOOST_CHECK_EQUAL(submitted.nTime, 1);
    BOOST_CHECK_EQUAL(submitted.nNonce, 2);

    BOOST_TEST_MESSAGE("The node's rejection reason is relayed");
    {
        LOCK(tester.m_state->m);
        tester.m_state->txs = {known, unknown};
        tester.m_state->check_block_reason = "bad-cb-amount";
    }
    SendProposeTemplate(tester, /*request_id=*/9, wtxids);
    BOOST_CHECK_EQUAL(ExpectProposeTemplateError(tester, 9, "bad-cb-amount"), "mock rejection");
    BOOST_CHECK_EQUAL(tester.GetBlockTemplateCount(), 1);

    // Let the sv2-saveblk thread finish.
    UninterruptibleSleep(std::chrono::milliseconds{1000});
    tester.m_mining_control->Shutdown();
}

// Checks that need no node call are answered right away, and nothing is
// looked up during initial block download.
BOOST_AUTO_TEST_CASE(propose_template_rejected_before_node_call)
{
    TPTester tester{};
    tester.handshake();
    tester.SendSetupConnection(/*peer_id=*/0, node::REQUIRES_JOB_VALIDATION);

    const CTransactionRef known{MakeDummyTx()};
    WITH_LOCK(tester.m_state->m, tester.m_state->txs = {known});
    const std::vector<Wtxid> wtxids{known->GetWitnessHash()};

    BOOST_TEST_MESSAGE("A transaction can only appear once");
    SendProposeTemplate(tester, /*request_id=*/1, {known->GetWitnessHash(), known->GetWitnessHash()});
    ExpectProposeTemplateError(tester, 1, "duplicate-wtxid");

    BOOST_TEST_MESSAGE("The coinbase must decode");
    node::Sv2NetMsg bad_coinbase{TestProposeTemplateMsg(/*request_id=*/2, wtxids)};
    // The scriptSig length byte: after request_id, version, the prefix length
    // and nVersion, marker and flag, input count and prevout.
    bad_coinbase.m_msg[4 + 4 + 2 + 4 + 2 + 1 + 36] = 101;
    tester.receiveMessage(bad_coinbase);
    // libc++ appends the iostream error category to what().
    BOOST_CHECK(ExpectProposeTemplateError(tester, 2, "bad-cb-decode").starts_with("coinbase scriptSig length out of range"));

    BOOST_TEST_MESSAGE("Nothing is validated during initial block download");
    tester.m_state->in_ibd = true;
    SendProposeTemplate(tester, /*request_id=*/3, wtxids);
    BOOST_CHECK_EQUAL(ExpectProposeTemplateError(tester, 3, "job-validation-unavailable"), "initial block download");
    BOOST_CHECK_EQUAL(tester.m_state->witness_lookup_calls.load(), 0);
    BOOST_CHECK_EQUAL(tester.m_mining_control->GetCreateWeights().size(), 0);

    tester.m_state->in_ibd = false;
    SendProposeTemplate(tester, /*request_id=*/4, wtxids);
    BOOST_CHECK_EQUAL(ReceiveProposeTemplateSuccess(tester).request_id, 4);
    BOOST_CHECK_EQUAL(tester.m_state->witness_lookup_calls.load(), 1);
    tester.m_mining_control->Shutdown();
}

// A request waiting for transactions is forgotten after a while, or when the
// client has too many of them.
BOOST_AUTO_TEST_CASE(propose_template_pending_limits)
{
    TPTester tester{};
    tester.handshake();
    tester.SendSetupConnection(/*peer_id=*/0, node::REQUIRES_JOB_VALIDATION);

    const CTransactionRef unknown{MakeOtherDummyTx()};
    const std::vector<Wtxid> wtxids{unknown->GetWitnessHash()};

    BOOST_TEST_MESSAGE("A request expires");
    SendProposeTemplate(tester, /*request_id=*/1, wtxids);
    ReceiveProvideMissingTransactions(tester);
    SetMockTime(GetMockTime() + PENDING_PROPOSAL_TIMEOUT);
    SendProvideMissingTransactions(tester, /*request_id=*/1, {unknown});
    ExpectProposeTemplateError(tester, 1, "unknown-request-id");

    BOOST_TEST_MESSAGE("The oldest request makes room for one too many");
    for (uint32_t request_id{10}; request_id < 10 + MAX_PENDING_PROPOSALS + 1; ++request_id) {
        SendProposeTemplate(tester, request_id, wtxids);
        BOOST_CHECK_EQUAL(ReceiveProvideMissingTransactions(tester).first, request_id);
        // Distinct expiry times, so the oldest is well defined.
        SetMockTime(GetMockTime() + std::chrono::seconds{1});
    }
    SendProvideMissingTransactions(tester, /*request_id=*/10, {unknown});
    ExpectProposeTemplateError(tester, 10, "unknown-request-id");
    SendProvideMissingTransactions(tester, /*request_id=*/11, {unknown});
    BOOST_CHECK_EQUAL(ReceiveProposeTemplateSuccess(tester).request_id, 11);
    tester.m_mining_control->Shutdown();
}

// Validation runs off the networking thread, one proposal at a time per
// template provider, with a bounded number waiting per client.
BOOST_AUTO_TEST_CASE(propose_template_off_networking_thread)
{
    TPTester tester{};
    tester.handshake();
    tester.SendSetupConnection(/*peer_id=*/0, node::REQUIRES_JOB_VALIDATION);
    // The client also receives templates, so there is one to ask about.
    tester.SendCoinbaseOutputConstraints();
    const uint64_t template_id{tester.ReceiveTemplatePair()};

    const CTransactionRef known{MakeDummyTx()};
    WITH_LOCK(tester.m_state->m, tester.m_state->txs = {known});
    const std::vector<Wtxid> wtxids{known->GetWitnessHash()};

    BOOST_TEST_MESSAGE("Other messages are answered while the node checks a proposal");
    tester.m_mining_control->PauseCheckBlock(true);
    SendProposeTemplate(tester, /*request_id=*/1, wtxids);
    BOOST_REQUIRE(tester.m_mining_control->WaitForCheckBlockCalls(1));
    {
        DataStream ss{};
        ss << template_id;
        std::vector<uint8_t> template_id_bytes(8);
        ss >> MakeWritableByteSpan(template_id_bytes);
        node::Sv2NetMsg request{node::Sv2MsgType::REQUEST_TRANSACTION_DATA, std::move(template_id_bytes)};
        tester.receiveMessage(request);
        Sv2NetMsg reply{node::Sv2MsgType::REQUEST_TRANSACTION_DATA_SUCCESS, {}};
        tester.PeerReceiveBytes(0, &reply);
        BOOST_CHECK(reply.m_msg_type == node::Sv2MsgType::REQUEST_TRANSACTION_DATA_SUCCESS);
    }

    BOOST_TEST_MESSAGE("Proposals wait their turn, up to a limit");
    for (uint32_t request_id{2}; request_id <= MAX_PROPOSALS_IN_FLIGHT; ++request_id) {
        SendProposeTemplate(tester, request_id, wtxids);
    }
    SendProposeTemplate(tester, /*request_id=*/MAX_PROPOSALS_IN_FLIGHT + 1, wtxids);
    ExpectProposeTemplateError(tester, MAX_PROPOSALS_IN_FLIGHT + 1, "job-validation-unavailable");
    BOOST_TEST_MESSAGE("A waiting request id can't be reused");
    SendProposeTemplate(tester, /*request_id=*/2, wtxids);
    ExpectProposeTemplateError(tester, 2, "duplicate-request-id");
    BOOST_CHECK_EQUAL(tester.GetBlockTemplateCount(), 1);

    BOOST_TEST_MESSAGE("They are validated in order");
    tester.m_mining_control->PauseCheckBlock(false);
    for (uint32_t request_id{1}; request_id <= MAX_PROPOSALS_IN_FLIGHT; ++request_id) {
        BOOST_CHECK_EQUAL(ReceiveProposeTemplateSuccess(tester).request_id, request_id);
    }
    BOOST_CHECK_EQUAL(tester.GetBlockTemplateCount(), 1 + MAX_PROPOSALS_IN_FLIGHT);
    tester.m_mining_control->Shutdown();
}

// A validated template lives in the cache like our own and is pruned with
// them after the next block.
BOOST_AUTO_TEST_CASE(propose_template_pruned_after_new_tip)
{
    TPTester tester{};
    tester.handshake();
    tester.SendSetupConnection(/*peer_id=*/0, node::REQUIRES_JOB_VALIDATION);

    const CTransactionRef known{MakeDummyTx()};
    WITH_LOCK(tester.m_state->m, tester.m_state->txs = {known});
    const std::vector<Wtxid> wtxids{known->GetWitnessHash()};

    BOOST_TEST_MESSAGE("Without templates, the proposal tells us the node's tip");
    tester.m_mining_control->TriggerNewTip();
    SetMockTime(GetMockTime() + std::chrono::seconds{15});
    SendProposeTemplate(tester, /*request_id=*/1, wtxids);
    const ProposeTemplateSuccess first{ReceiveProposeTemplateSuccess(tester)};
    BOOST_CHECK(first.prev_hash != uint256{});
    // Would be pruned within 100ms if the template provider still thought
    // the previous tip was the best one.
    UninterruptibleSleep(std::chrono::milliseconds{300});
    BOOST_CHECK_EQUAL(tester.GetBlockTemplateCount(), 1);

    BOOST_TEST_MESSAGE("A template for the next block makes it stale");
    tester.SendCoinbaseOutputConstraints();
    tester.ReceiveTemplatePair();
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 2);
    tester.m_mining_control->TriggerNewTip();
    tester.ReceiveTemplatePair();
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 3);
    SetMockTime(GetMockTime() + std::chrono::seconds{15});
    const auto start{std::chrono::steady_clock::now()};
    while (tester.GetBlockTemplateCount() > 1 && std::chrono::steady_clock::now() - start < std::chrono::seconds{2}) {
        UninterruptibleSleep(std::chrono::milliseconds{10});
    }
    BOOST_REQUIRE_EQUAL(tester.GetBlockTemplateCount(), 1);
    BOOST_CHECK(!WITH_LOCK(tester.m_tp->m_tp_mutex, return tester.m_tp->GetBlockTemplates().contains(first.template_id)));
    tester.m_mining_control->Shutdown();
}

// Bitcoin Core v31 can neither look up transactions by wtxid nor submit a
// block we assembled, so the flag is refused there.
BOOST_AUTO_TEST_CASE(propose_template_unsupported_on_v31)
{
    TPTester tester{Sv2TemplateProviderOptions{.is_test = true}, MockNodeVersion::V31};
    tester.handshake();

    node::Sv2NetMsg setup{tester.SetupConnectionMsg()};
    setup.m_msg[5] = node::REQUIRES_JOB_VALIDATION;
    tester.receiveMessage(setup);
    Sv2NetMsg response{node::Sv2MsgType::SETUP_CONNECTION_ERROR, {}};
    // flags, STR0_255 "unsupported-feature-flags"
    BOOST_REQUIRE_EQUAL(tester.PeerReceiveBytes(0, &response), SV2_HEADER_ENCRYPTED_SIZE + 4 + 1 + 25 + Poly1305::TAGLEN);
    BOOST_REQUIRE(response.m_msg_type == node::Sv2MsgType::SETUP_CONNECTION_ERROR);
    DataStream ss{response.m_msg};
    uint32_t flags;
    std::string error_code;
    ss >> flags >> Using<node::Sv2Bytes255Formatter>(error_code);
    BOOST_CHECK_EQUAL(flags, node::REQUIRES_JOB_VALIDATION);
    BOOST_CHECK_EQUAL(error_code, "unsupported-feature-flags");
    tester.m_mining_control->Shutdown();
}

//! Wait until the template provider has flagged every client for disconnection.
static bool WaitForNoConnectedClients(TPTester& tester)
{
    for (int i = 0; i < 300; ++i) {
        if (tester.m_tp->ConnectedClientCount() == 0) return true;
        UninterruptibleSleep(std::chrono::milliseconds{10});
    }
    return false;
}

//! Wait until the template provider tracks exactly n client handler threads.
static bool WaitForClientThreadCount(TPTester& tester, size_t n)
{
    for (int i = 0; i < 500; ++i) {
        if (tester.m_tp->ClientThreadCount() == n) return true;
        UninterruptibleSleep(std::chrono::milliseconds{10});
    }
    return false;
}

// Bitcoin Core v32 accepts a block_reserved_weight of up to MAX_BLOCK_WEIGHT.
BOOST_AUTO_TEST_CASE(coinbase_constraints_that_fit_in_a_block)
{
    TPTester tester{};
    {
        LOCK(tester.m_state->m);
        tester.m_state->max_reserved_weight = MAX_BLOCK_WEIGHT;
    }
    tester.handshake();
    tester.SendSetupConnection();
    tester.SendCoinbaseOutputConstraints(/*peer_id=*/0, /*max_additional_size=*/999'608);
    tester.ReceiveTemplatePair();
    BOOST_CHECK_EQUAL(tester.m_tp->ConnectedClientCount(), 1U);
    const auto weights{tester.m_mining_control->GetCreateWeights()};
    BOOST_REQUIRE(!weights.empty());
    BOOST_CHECK_EQUAL(weights.front(), MAX_BLOCK_WEIGHT);
    tester.m_mining_control->Shutdown();
}

// A client whose CoinbaseOutputConstraints are rejected is disconnected
// without a template ever being built for it. One byte more than above needs
// more weight than fits in a block, which Bitcoin Core v32 rejects.
BOOST_AUTO_TEST_CASE(coinbase_constraints_beyond_block_weight_disconnects)
{
    TPTester tester{};
    tester.handshake();
    tester.SendSetupConnection();
    BOOST_REQUIRE_EQUAL(tester.m_tp->ConnectedClientCount(), 1U);

    tester.SendCoinbaseOutputConstraints(/*peer_id=*/0, /*max_additional_size=*/999'609);
    BOOST_CHECK(WaitForNoConnectedClients(tester));
    BOOST_CHECK(tester.m_mining_control->GetCreateWeights().empty());
}

// A node running with a lower -blockmaxweight rejects a reserved weight that
// sv2-tp can't check up front. Log why and disconnect the client, rather than
// leave it connected without templates.
BOOST_AUTO_TEST_CASE(template_creation_failure_disconnects_client)
{
    Sv2LogCapture logs;
    TPTester tester{};
    {
        LOCK(tester.m_state->m);
        tester.m_state->max_reserved_weight = 100'000; // like -blockmaxweight=100000
    }
    tester.handshake();
    tester.SendSetupConnection();
    // Reserved weight 1168 + 400 + 4 * 30'000 = 121'568: fits in a block, but not in this node's limit.
    tester.SendCoinbaseOutputConstraints(/*peer_id=*/0, /*max_additional_size=*/30'000);
    BOOST_CHECK(WaitForNoConnectedClients(tester));
    BOOST_CHECK(logs.WaitFor("Could not create a template for client id=0, disconnecting: "));
    const auto weights{tester.m_mining_control->GetCreateWeights()};
    BOOST_CHECK(std::find(weights.begin(), weights.end(), uint64_t{121'568}) != weights.end());
}

// An interrupted template creation returns no template. The handler must
// disconnect its client even if the template provider itself is still running.
BOOST_AUTO_TEST_CASE(template_creation_interrupted_disconnects_client)
{
    TPTester tester{};
    tester.handshake();
    tester.SendSetupConnection();
    tester.m_mining_proxy->interrupt();
    tester.SendCoinbaseOutputConstraints();
    BOOST_REQUIRE(tester.m_mining_control->WaitForCreateCalls(1));
    BOOST_CHECK(WaitForNoConnectedClients(tester));
}

// Any other failure that ends the client's handler thread must also disconnect
// the client, since no thread will send it templates anymore.
BOOST_AUTO_TEST_CASE(handler_failure_disconnects_client)
{
    TPTester tester{};
    tester.handshake();
    tester.SendSetupConnection();
    tester.SendCoinbaseOutputConstraints();
    tester.ReceiveTemplatePair();
    BOOST_REQUIRE(tester.m_mining_control->WaitForWaitNext(1));
    tester.m_mining_control->FailWaitNext();
    BOOST_CHECK(WaitForNoConnectedClients(tester));
}

// Larger constraints sent after a template was already delivered take the
// regeneration path, which must log and disconnect in the same way.
BOOST_AUTO_TEST_CASE(updated_constraints_beyond_node_limit_disconnect)
{
    Sv2LogCapture logs;
    TPTester tester{};
    {
        LOCK(tester.m_state->m);
        tester.m_state->max_reserved_weight = 100'000; // like -blockmaxweight=100000
    }
    tester.handshake();
    tester.SendSetupConnection();
    tester.SendCoinbaseOutputConstraints();
    tester.ReceiveTemplatePair();
    BOOST_REQUIRE(tester.m_mining_control->WaitForWaitNext(1));

    // Reserved weight 121'568 fits in a block, but not in this node's limit.
    tester.SendCoinbaseOutputConstraints(/*peer_id=*/0, /*max_additional_size=*/30'000);
    BOOST_CHECK(WaitForNoConnectedClients(tester));
    BOOST_CHECK(logs.WaitFor("Could not create a template for client id=0, disconnecting: "));
    const auto weights{tester.m_mining_control->GetCreateWeights()};
    BOOST_REQUIRE(!weights.empty());
    BOOST_CHECK_EQUAL(weights.back(), uint64_t{121'568});
}

// A constraints update during createNewBlock() must invalidate the result,
// rather than label it with the newer generation and send undersized work.
BOOST_AUTO_TEST_CASE(constraints_changed_during_template_creation)
{
    for (const bool regenerate : {false, true}) {
        BOOST_TEST_CONTEXT("regenerate=" << regenerate) {
            TPTester tester{};
            tester.handshake();
            tester.SendSetupConnection();
            size_t create_calls{0};
            if (regenerate) {
                tester.SendCoinbaseOutputConstraints();
                tester.ReceiveTemplatePair();
                BOOST_REQUIRE(tester.m_mining_control->WaitForWaitNext(1));
                create_calls = 1;
            }

            tester.m_mining_control->PauseCreate(true);
            tester.SendCoinbaseOutputConstraints(/*peer_id=*/0, /*max_additional_size=*/1);
            BOOST_REQUIRE(tester.m_mining_control->WaitForCreateCalls(create_calls + 1));
            tester.SendCoinbaseOutputConstraints(/*peer_id=*/0, /*max_additional_size=*/30'000);

            // A response to a subsequent message on the same connection confirms
            // that the updated constraints were stored before creation resumes.
            node::Sv2NetMsg request{node::Sv2MsgType::REQUEST_TRANSACTION_DATA, {0xe7, 0x03, 0, 0, 0, 0, 0, 0}};
            tester.receiveMessage(request);
            node::Sv2NetMsg response{node::Sv2MsgType::REQUEST_TRANSACTION_DATA_ERROR, {}};
            tester.PeerReceiveBytes(0, &response);
            BOOST_REQUIRE(response.m_msg_type == node::Sv2MsgType::REQUEST_TRANSACTION_DATA_ERROR);
            tester.m_mining_control->PauseCreate(false);

            // Only the rebuilt template should have been cached and sent.
            tester.ReceiveTemplatePair();
            BOOST_REQUIRE(tester.m_mining_control->WaitForWaitNext(1));
            const auto weights{tester.m_mining_control->GetCreateWeights()};
            BOOST_REQUIRE_EQUAL(weights.size(), create_calls + 2);
            BOOST_CHECK_EQUAL(weights[create_calls], node::MIN_BLOCK_RESERVED_WEIGHT);
            BOOST_CHECK_EQUAL(weights.back(), node::ReservedWeightForCoinbaseOutputs(30'000));
            BOOST_CHECK_EQUAL(tester.GetBlockTemplateCount(), create_calls + 1);
            tester.m_mining_control->Shutdown();
        }
    }
}

// Handler threads of clients that disconnected are joined, rather than kept
// until shutdown.
BOOST_AUTO_TEST_CASE(client_threads_joined_after_disconnect)
{
    constexpr size_t NUM_CLIENTS{3};
    TPTester tester{};
    for (size_t peer_id = 0; peer_id < NUM_CLIENTS; ++peer_id) {
        tester.handshake(peer_id);
        tester.SendSetupConnection(peer_id);
        tester.SendCoinbaseOutputConstraints(peer_id);
        tester.ReceiveTemplatePair(peer_id);
    }
    BOOST_REQUIRE(tester.m_mining_control->WaitForWaitNext(NUM_CLIENTS));
    BOOST_REQUIRE(WaitForClientThreadCount(tester, NUM_CLIENTS));

    // Constraints that can't fit in a block disconnect each client.
    for (size_t peer_id = 0; peer_id < NUM_CLIENTS; ++peer_id) {
        tester.SendCoinbaseOutputConstraints(peer_id, /*max_additional_size=*/999'609);
    }
    BOOST_REQUIRE(WaitForNoConnectedClients(tester));
    // Each handler notices its client is gone when waitNext() times out,
    // after about a second in tests.
    WaitForClientThreadCount(tester, 0);
    BOOST_CHECK_EQUAL(tester.m_tp->ClientThreadCount(), 0U);

    // A client that connects afterwards gets a handler thread of its own.
    tester.handshake(NUM_CLIENTS);
    tester.SendSetupConnection(NUM_CLIENTS);
    tester.SendCoinbaseOutputConstraints(NUM_CLIENTS);
    tester.ReceiveTemplatePair(NUM_CLIENTS);
    WaitForClientThreadCount(tester, 1);
    BOOST_CHECK_EQUAL(tester.m_tp->ClientThreadCount(), 1U);
    tester.m_mining_control->Shutdown();
}

// Bitcoin Core stores a submitted coinbase in the template even when it
// rejects the block, so a later RequestTransactionData must not read the
// coinbase, which may have no inputs.
BOOST_AUTO_TEST_CASE(request_transaction_data_after_coinbase_without_inputs)
{
    TPTester tester{};
    tester.handshake();
    tester.SendSetupConnection();
    tester.SendCoinbaseOutputConstraints();
    const uint64_t template_id{tester.ReceiveTemplatePair()};

    tester.SendSubmitSolutionCoinbase(template_id, CMutableTransaction{}); // no inputs, no outputs

    DataStream ss;
    ss << template_id;
    std::vector<unsigned char> template_id_bytes(8);
    ss >> MakeWritableByteSpan(template_id_bytes);
    node::Sv2NetMsg request{node::Sv2MsgType::REQUEST_TRANSACTION_DATA, std::move(template_id_bytes)};
    tester.receiveMessage(request);

    // The TP must still be alive and answer without reading the coinbase.
    node::Sv2NetMsg reply{node::Sv2MsgType::REQUEST_TRANSACTION_DATA_SUCCESS, {}};
    BOOST_REQUIRE(tester.PeerReceiveBytes(0, &reply) > 0);
    BOOST_REQUIRE(reply.m_msg_type == node::Sv2MsgType::REQUEST_TRANSACTION_DATA_SUCCESS);
    DataStream reply_ss{reply.m_msg};
    uint64_t reply_template_id;
    uint16_t excess_data_len, tx_count;
    reply_ss >> reply_template_id >> excess_data_len >> tx_count;
    BOOST_CHECK_EQUAL(reply_template_id, template_id);
    BOOST_CHECK_EQUAL(excess_data_len, 0);
    BOOST_CHECK_EQUAL(tx_count, 0);

    // Let the sv2-saveblk thread finish, it uses the IPC connection.
    UninterruptibleSleep(std::chrono::milliseconds{1000});
    tester.m_mining_control->Shutdown();
}

BOOST_AUTO_TEST_SUITE_END()
