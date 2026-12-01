// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <sv2/connman.h>
#include <sv2/block_options.h>
#include <sv2/messages.h>
#include <logging.h>
#include <sync.h>
#include <util/thread.h>

#include <algorithm>

using node::Sv2MsgType;

Sv2Connman::~Sv2Connman()
{
    AssertLockNotHeld(m_clients_mutex);

    {
        LOCK(m_clients_mutex);
        for (const auto& client : m_sv2_clients) {
            LogTrace(BCLog::SV2, "Disconnecting client id=%zu\n",
                    client.first);
            LOCK(client.second->cs_status);
            client.second->m_disconnect_flag = true;
        }
        DisconnectFlagged();
    }

    Interrupt();
    StopThreads();
}

bool Sv2Connman::Start(Sv2EventsInterface* msgproc, std::string host, uint16_t port, size_t max_connections, uint32_t supported_flags)
{
    m_msgproc = msgproc;
    m_max_connections = max_connections;
    m_supported_flags = supported_flags;

    if (!Bind(host, port)) return false;

    SockMan::Options sockman_options;
    StartSocketsThreads(sockman_options);

    return true;
}

bool Sv2Connman::Bind(std::string host, uint16_t port)
{
    const std::optional<CService> addr_bind{Lookup(host, port, /*fAllowLookup=*/false)};
    if (!addr_bind) {
        LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Template Provider bind address must be a numeric IP address: %s\n", host);
        return false;
    }

    bilingual_str error;
    if (!BindAndStartListening(*addr_bind, error)) {
        LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Template Provider failed to bind to port %d: %s\n", port, error.original);
        return false;
    }

    LogPrintLevel(BCLog::SV2, BCLog::Level::Info, "Template Provider listening on %s:%d\n", host, port);

    return true;
}


void Sv2Connman::DisconnectFlagged()
{
    AssertLockHeld(m_clients_mutex);

    // Remove clients that are flagged for disconnection.
    auto it = m_sv2_clients.begin();
    while(it != m_sv2_clients.end()) {
        std::shared_ptr<Sv2Client> client{it->second};
        LOCK(client->cs_send);
        LOCK(client->cs_status);
        if (client->m_disconnect_flag && (client->m_send_messages.empty() || client->m_send_failed)) {
            CloseConnection(it->second->m_id);
            it = m_sv2_clients.erase(it);
        } else {
            it++;
        }
    }
}

void Sv2Connman::EventIOLoopCompletedForAll()
{
    LOCK(m_clients_mutex);
    DisconnectFlagged();
}

void Sv2Connman::Interrupt()
{
    interruptNet();
}

void Sv2Connman::StopThreads()
{
    JoinSocketsThreads();
}

std::shared_ptr<Sv2Client> Sv2Connman::GetClientById(NodeId node_id) const
{
    auto it{m_sv2_clients.find(node_id)};
    if (it != m_sv2_clients.end()) {
        return it->second;
    }
    return nullptr;
}

bool Sv2Connman::EventNewConnectionAccepted(NodeId node_id,
                                          const CService& addr_bind_,
                                          const CService& addr_)
{
    Assume(m_certificate);
    LOCK(m_clients_mutex);
    if (m_max_connections > 0 && m_sv2_clients.size() >= m_max_connections) {
        LogDebug(BCLog::SV2, "Connection from %s rejected: maximum connection limit (%zu) reached\n",
                 addr_.ToStringAddrPort(), m_max_connections);
        return false;
    }
    std::unique_ptr transport = std::make_unique<Sv2Transport>(m_static_key, m_certificate.value());
    auto client = std::make_shared<Sv2Client>(node_id, std::move(transport));
    LogPrintLevel(BCLog::SV2, BCLog::Level::Trace, "New client id=%zu connected\n", node_id);
    m_sv2_clients.emplace(node_id, std::move(client));
    return true;
}

std::pair<size_t, bool> Sv2Connman::SendMessagesAsBytes(Sv2Client& client)
{
    auto it = client.m_send_messages.begin();
    std::optional<bool> expected_more;
    size_t total_sent = 0;

    while (true) {
        if (it != client.m_send_messages.end()) {
            // If possible, move one message from the send queue to the transport.
            // This fails when there is an existing message still being sent,
            // or when the handshake has not yet completed.
            //
            // Wrap Sv2NetMsg inside CSerializedNetMsg for transport
            CSerializedNetMsg net_msg{*it};
            if (client.m_transport->SetMessageToSend(net_msg)) {
                ++it;
            }
        }

        const auto& [data, more, _m_message_type] =
            client.m_transport->GetBytesToSend(/*have_next_message=*/it != client.m_send_messages.end());

        // We rely on the 'more' value returned by GetBytesToSend to correctly predict whether more
        // bytes are still to be sent, to correctly set the MSG_MORE flag. As a sanity check,
        // verify that the previously returned 'more' was correct.
        if (expected_more.has_value()) Assume(!data.empty() == *expected_more);
        expected_more = more;

        ssize_t sent = 0;
        std::string errmsg;

        if (!data.empty()) {
            LogPrintLevel(BCLog::SV2, BCLog::Level::Trace,
                          "Send %d bytes to client id=%zu\n", data.size(), client.m_id);

            sent = SendBytes(client.m_id, data, more, errmsg);
        }

        if (sent > 0) {
            client.m_transport->MarkBytesSent(sent);
            total_sent += sent;
            if (static_cast<size_t>(sent) != data.size()) {
                // could not send full message; stop sending more
                break;
            }
        } else {
            if (sent < 0) {
                LogDebug(BCLog::NET, "socket send error for peer=%d: %s\n",
                         client.m_id, errmsg);
                CloseConnection(client.m_id);
                client.m_send_failed = true;
                LOCK(client.cs_status);
                client.m_disconnect_flag = true;
            }
            break;
        }
    }

    // Clear messages that have been handed to transport from the queue
    client.m_send_messages.erase(client.m_send_messages.begin(), it);

    return {total_sent, expected_more.value_or(false)};
}

void Sv2Connman::TryOptimisticSend(Sv2Client& client)
{
    AssertLockHeld(client.cs_send);
    SendMessagesAsBytes(client);
}

bool Sv2Connman::ShouldTryToSend(NodeId node_id) const
{
    AssertLockNotHeld(m_clients_mutex);

    auto client{WITH_LOCK(m_clients_mutex, return GetClientById(node_id);)};
    if (client == nullptr) return false;

    LOCK(client->cs_send);
    // Sending is possible if either there are bytes to send right now, or if
    // there will be once a queued message is handed to the transport.
    const auto& [to_send, more, _m_message_type] =
        client->m_transport->GetBytesToSend(/*have_next_message=*/!client->m_send_messages.empty());
    return !to_send.empty() || more;
}

void Sv2Connman::EventReadyToSend(NodeId node_id, bool& cancel_recv)
{
    AssertLockNotHeld(m_clients_mutex);

    auto client{WITH_LOCK(m_clients_mutex, return GetClientById(node_id);)};
    if (client == nullptr) {
        cancel_recv = true;
        return;
    }

    LOCK(client->cs_send);
    const auto [total_sent, more_pending] = SendMessagesAsBytes(*client);

    // If both receiving and (non-optimistic) sending were possible, we first attempt
    // sending. If that succeeds, but does not fully drain the send queue, do not
    // attempt to receive. This avoids needlessly queueing data if the remote peer
    // is slow at receiving data, by means of TCP flow control. We only do this when
    // sending actually succeeded to make sure progress is always made; otherwise a
    // deadlock would be possible when both sides have data to send, but neither is
    // receiving.
    cancel_recv = total_sent > 0 && more_pending;
}

void Sv2Connman::EventGotData(Id id, std::span<const uint8_t> data)
{
    AssertLockNotHeld(m_clients_mutex);

    auto client{WITH_LOCK(m_clients_mutex, return GetClientById(id);)};
    if (client == nullptr) {
        return;
    }

    try {
        while (data.size() > 0) {
            // absorb network data
            if (!client->m_transport->ReceivedBytes(data)) {
                // Serious transport problem
                LogPrintLevel(BCLog::SV2, BCLog::Level::Trace, "Transport problem, disconnecting client id=%zu\n",
                                client->m_id);
                // TODO: should we even bother with this?
                LOCK(client->cs_status);
                client->m_disconnect_flag = true;
                break;
            }

            if (client->m_transport->ReceivedMessageComplete()) {
                bool dummy_reject_message = false;
                Sv2NetMsg msg = client->m_transport->GetReceivedMessage(std::chrono::milliseconds(0), dummy_reject_message);
                ProcessSv2Message(msg, *client.get());
            }
        }
    } catch (const std::exception& e) {
        LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Received error when processing client id=%zu message: %s\n", client->m_id, e.what());
        LOCK(client->cs_status);
        client->m_disconnect_flag = true;
    }

}

void Sv2Connman::EventGotEOF(NodeId node_id)
{
    auto client{WITH_LOCK(m_clients_mutex, return GetClientById(node_id);)};
    if (client == nullptr) return;
    LOCK(client->cs_status);
    client->m_disconnect_flag = true;
}

void Sv2Connman::EventGotPermanentReadError(NodeId node_id, const std::string& errmsg)
{
    auto client{WITH_LOCK(m_clients_mutex, return GetClientById(node_id);)};
    if (client == nullptr) return;
    LOCK(client->cs_status);
    client->m_disconnect_flag = true;
}

void Sv2Connman::ProcessSv2Message(const Sv2NetMsg& sv2_net_msg, Sv2Client& client)
{
    uint8_t msg_type[1] = {uint8_t(sv2_net_msg.m_msg_type)};
    const auto msg_name{node::SV2_MSG_NAMES.find(sv2_net_msg.m_msg_type)};
    LogPrintLevel(BCLog::SV2, BCLog::Level::Debug, "Received 0x%s %s from client id=%zu\n",
                   // After clang-17:
                   // std::format("{:x}", uint8_t(sv2_net_msg.m_msg_type)),
                   HexStr(msg_type),
                   msg_name == node::SV2_MSG_NAMES.end() ? "unknown" : msg_name->second, client.m_id);

    DataStream ss (sv2_net_msg.m_msg);

    if (WITH_LOCK(client.cs_status, return client.m_disconnect_flag)) {
        // Don't bother processing new messages if we are about to disconnect when the
        // send queue empties. This also prevents us from appending to the send queue
        // when m_disconnect_flag is set.
        return;
    }

    switch (sv2_net_msg.m_msg_type)
    {
    case Sv2MsgType::SETUP_CONNECTION:
    {
        if (WITH_LOCK(client.cs_status, return client.m_setup_connection_confirmed)) {
            LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Client client id=%zu connection has already been confirmed\n",
                          client.m_id);
            return;
        }

        node::Sv2SetupConnectionMsg setup_conn;
        try {
            ss >> setup_conn;
        } catch (const std::exception& e) {
            LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Received invalid SetupConnection message from client id=%zu: %s\n",
                          client.m_id, e.what());
            LOCK(client.cs_status);
            client.m_disconnect_flag = true;
            return;
        }

        LOCK(client.cs_send);
        const uint32_t unsupported_flags{setup_conn.m_required_flags & ~m_supported_flags};

        // Disconnect a client that connects on the wrong subprotocol.
        if (setup_conn.m_protocol != node::TEMPLATE_DISTRIBUTION_PROTOCOL) {
            node::Sv2SetupConnectionErrorMsg setup_conn_err{unsupported_flags, std::string{"unsupported-protocol"}};

            LogPrintLevel(BCLog::SV2, BCLog::Level::Debug, "Send 0x02 SetupConnectionError to client id=%zu\n",
                          client.m_id);
            client.m_send_messages.emplace_back(setup_conn_err);

            LOCK(client.cs_status);
            client.m_disconnect_flag = true;
            return;
        }

        // Disconnect a client if they are not running a compatible protocol version.
        const uint16_t used_version{std::min(setup_conn.m_max_version, node::TEMPLATE_DISTRIBUTION_MAX_VERSION)};
        if (used_version < setup_conn.m_min_version || used_version < node::TEMPLATE_DISTRIBUTION_MIN_VERSION) {
            node::Sv2SetupConnectionErrorMsg setup_conn_err{unsupported_flags, std::string{"protocol-version-mismatch"}};
            LogPrintLevel(BCLog::SV2, BCLog::Level::Debug, "Send 0x02 SetupConnection.Error to client id=%zu\n",
                          client.m_id);
            client.m_send_messages.emplace_back(setup_conn_err);

            LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Received a connection from client id=%zu with incompatible protocol_versions: min_version: %d, max_version: %d\n",
                          client.m_id, setup_conn.m_min_version, setup_conn.m_max_version);

            LOCK(client.cs_status);
            client.m_disconnect_flag = true;
            return;
        }

        if (unsupported_flags != 0) {
            node::Sv2SetupConnectionErrorMsg setup_conn_err{unsupported_flags, std::string{"unsupported-feature-flags"}};
            LogPrintLevel(BCLog::SV2, BCLog::Level::Debug, "Send 0x02 SetupConnection.Error to client id=%zu\n",
                          client.m_id);
            client.m_send_messages.emplace_back(setup_conn_err);

            LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Received a connection from client id=%zu with unsupported feature flags: 0x%x\n",
                          client.m_id, unsupported_flags);

            LOCK(client.cs_status);
            client.m_disconnect_flag = true;
            return;
        }

        // Echo the optional features the client asked for and we support.
        const uint32_t accepted_flags{setup_conn.m_required_flags & m_supported_flags};
        LogPrintLevel(BCLog::SV2, BCLog::Level::Debug, "Send 0x01 SetupConnection.Success (flags=0x%x) to client id=%zu\n",
                      accepted_flags, client.m_id);
        node::Sv2SetupConnectionSuccessMsg setup_success{used_version, m_required_flags | accepted_flags};
        client.m_send_messages.emplace_back(setup_success);

        LOCK(client.cs_status);
        client.m_protocol_version = used_version;
        client.m_setup_connection_confirmed = true;
        client.m_job_validation = (accepted_flags & node::REQUIRES_JOB_VALIDATION) != 0;

        break;
    }
    case Sv2MsgType::COINBASE_OUTPUT_CONSTRAINTS:
    {
        {
            LOCK(client.cs_status);
            if (!client.m_setup_connection_confirmed) {
                client.m_disconnect_flag = true;
                return;
            }
        }

        node::Sv2CoinbaseOutputConstraintsMsg coinbase_output_constraints;
        try {
            ss >> coinbase_output_constraints;
        } catch (const std::exception& e) {
            LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Received invalid CoinbaseOutputConstraints message from client id=%zu: %s\n",
                          client.m_id, e.what());

            LOCK(client.cs_status);
            client.m_disconnect_flag = true;
            return;
        }

        uint32_t max_additional_size = coinbase_output_constraints.m_coinbase_output_max_additional_size;
        LogPrintLevel(BCLog::SV2, BCLog::Level::Debug, "coinbase_output_max_additional_size=%d bytes\n", max_additional_size);

        // Bitcoin Core v32 rejects a reserved weight that can't fit in a block,
        // rather than clamping it. The node's own -blockmaxweight can't be
        // queried, so only the consensus limit is checked here.
        const uint64_t reserved_weight{node::ReservedWeightForCoinbaseOutputs(max_additional_size)};
        if (reserved_weight > MAX_BLOCK_WEIGHT) {
            LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Received impossible CoinbaseOutputConstraints from client id=%zu: %d bytes need %d weight units, more than MAX_BLOCK_WEIGHT (%d)\n",
                          client.m_id, max_additional_size, reserved_weight, MAX_BLOCK_WEIGHT);

            LOCK(client.cs_status);
            client.m_disconnect_flag = true;
            return;
        }

        // Store the new size, bump constraints generation and interrupt the
        // client handler thread's waitNext() call so it immediately rebuilds
        // the template with the new constraints. Only a validated size marks
        // the client as ready for templates.
        {
            LOCK(client.cs_status);
            client.m_coinbase_tx_outputs_size = max_additional_size;
            client.m_coinbase_constraints_generation++;
            client.m_coinbase_output_constraints_recv = true;
            if (client.m_current_block_template != nullptr) {
                client.m_current_block_template->interruptWait();
            }
        }
        break;
    }
    case Sv2MsgType::SUBMIT_SOLUTION: {
        {
            LOCK(client.cs_status);
            // A reconnecting client may still have a template from its previous
            // connection. Even if it skips SetupConnection or
            // CoinbaseOutputConstraints, a solution is potentially worth a block
            // reward, so forward it. The template provider checks that the
            // template exists.
            if (!client.m_setup_connection_confirmed || !client.m_coinbase_output_constraints_recv) {
                LogPrintLevel(BCLog::SV2, BCLog::Level::Warning, "Received SubmitSolution before SetupConnection and CoinbaseOutputConstraints (setup_connection=%d, coinbase_output_constraints=%d) from client id=%zu\n",
                              client.m_setup_connection_confirmed, client.m_coinbase_output_constraints_recv, client.m_id);
            }
        }

        node::Sv2SubmitSolutionMsg submit_solution;
        try {
            ss >> submit_solution;
        } catch (const std::exception& e) {
            LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Received invalid SubmitSolution message from client id=%zu: %e\n",
                          client.m_id, e.what());
            return;
        }

        m_msgproc->SubmitSolution(submit_solution);

        break;
    }
    case Sv2MsgType::REQUEST_TRANSACTION_DATA:
    {
        node::Sv2RequestTransactionDataMsg request_tx_data;

        try {
            ss >> request_tx_data;
        } catch (const std::exception& e) {
            LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Received invalid RequestTransactionData message from client id=%zu: %e\n",
                          client.m_id, e.what());
            return;
        }

        bool setup_complete;
        {
            LOCK(client.cs_status);
            // A client that negotiated REQUIRES_JOB_VALIDATION does not need
            // CoinbaseOutputConstraints to be set up.
            setup_complete = client.m_setup_connection_confirmed && (client.m_coinbase_output_constraints_recv || client.m_job_validation);
            if (!setup_complete) {
                LogPrintLevel(BCLog::SV2, BCLog::Level::Warning, "Received RequestTransactionData before SetupConnection and CoinbaseOutputConstraints (setup_connection=%d, coinbase_output_constraints=%d) from client id=%zu\n",
                              client.m_setup_connection_confirmed, client.m_coinbase_output_constraints_recv, client.m_id);
            }
        }
        if (!setup_complete) {
            // Beyond the spec's explicit requirements, we retain cached templates
            // across client disconnects until normal pruning, and tolerate
            // out-of-order RequestTransactionData by replying with an error
            // instead of disconnecting. This lets a following SubmitSolution
            // use a template from the client's previous connection.
            node::Sv2RequestTransactionDataErrorMsg error{request_tx_data.m_template_id, "setup-incomplete"};
            LOCK(client.cs_send);
            client.m_send_messages.emplace_back(error);
            return;
        }

        m_msgproc->RequestTransactionData(client, request_tx_data);

        break;
    }
    case Sv2MsgType::PROPOSE_TEMPLATE:
    case Sv2MsgType::PROVIDE_MISSING_TRANSACTIONS_SUCCESS: {
        {
            LOCK(client.cs_status);
            // The spec forbids these messages on a connection that did not
            // negotiate the flag, so treat them like any other out-of-order
            // setup message.
            if (!client.m_setup_connection_confirmed || !client.m_job_validation) {
                LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Received %s without REQUIRES_JOB_VALIDATION (setup_connection=%d, job_validation=%d) from client id=%zu, disconnecting\n",
                              node::SV2_MSG_NAMES.at(sv2_net_msg.m_msg_type), client.m_setup_connection_confirmed, client.m_job_validation, client.m_id);
                client.m_disconnect_flag = true;
                return;
            }
        }

        if (sv2_net_msg.m_msg_type == Sv2MsgType::PROPOSE_TEMPLATE) {
            node::Sv2ProposeTemplateMsg propose_template;
            try {
                ss >> propose_template;
            } catch (const std::exception& e) {
                LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Received invalid ProposeTemplate message from client id=%zu: %s\n",
                              client.m_id, e.what());
                return;
            }
            m_msgproc->ProposeTemplate(client, std::move(propose_template));
        } else {
            node::Sv2ProvideMissingTransactionsSuccessMsg provide_missing_transactions;
            try {
                ss >> provide_missing_transactions;
            } catch (const std::exception& e) {
                LogPrintLevel(BCLog::SV2, BCLog::Level::Error, "Received invalid ProvideMissingTransactions.Success message from client id=%zu: %s\n",
                              client.m_id, e.what());
                return;
            }
            m_msgproc->ProvideMissingTransactions(client, std::move(provide_missing_transactions));
        }

        break;
    }
    default: {
        uint8_t msg_type[1]{uint8_t(sv2_net_msg.m_msg_type)};
        LogPrintLevel(BCLog::SV2, BCLog::Level::Warning, "Received unknown message type 0x%s from client id=%zu\n",
                      HexStr(msg_type), client.m_id);
        break;
    }
    }
}
