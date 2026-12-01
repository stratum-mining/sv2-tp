// Copyright (c) 2023-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SV2_MESSAGES_H
#define BITCOIN_SV2_MESSAGES_H

#include <net.h> // for CSerializedNetMsg and CNetMessage
#include <consensus/validation.h>
#include <cstdint>
#include <limits>
#include <primitives/transaction.h>
#include <script/script.h>
#include <span.h>
#include <sv2/coinbase_template.h>
#include <streams.h>
#include <string>
#include <vector>
#include <uint256.h>
#include <util/check.h>

class CBlock;
struct CMutableTransaction;
class CTxOut;
class ArithToUint256;

namespace node {
/** Template Distribution Protocol value used by SetupConnection. */
inline constexpr uint8_t TEMPLATE_DISTRIBUTION_PROTOCOL{0x02};
/** Supported spec versions for Template Distribution connections. */
inline constexpr uint16_t TEMPLATE_DISTRIBUTION_MIN_VERSION{2};
inline constexpr uint16_t TEMPLATE_DISTRIBUTION_MAX_VERSION{2};

/**
 * SetupConnection.flags bit: the client intends to send ProposeTemplate. We
 * echo it in SetupConnection.Success.flags when accepted.
 * https://github.com/stratum-mining/sv2-spec/discussions/239
 */
inline constexpr uint32_t REQUIRES_JOB_VALIDATION{1 << 0};

/**
 * A type used as the message length field in stratum v2 messages.
 */
using u24_t = uint8_t[3];

/**
 * Formatter for the STR0_255 and B0_255 types: a one-byte length followed by
 * that many bytes. Bitcoin's default string serialization uses a CompactSize
 * length instead, which differs from 253 bytes up.
 */
struct Sv2Bytes255Formatter
{
    template <typename Stream, typename V>
    void Ser(Stream& s, const V& v)
    {
        if (v.size() > 255) throw std::ios_base::failure("B0_255 length limit exceeded");
        s << static_cast<uint8_t>(v.size());
        if (!v.empty()) s.write(MakeByteSpan(v));
    }

    template <typename Stream, typename V>
    void Unser(Stream& s, V& v)
    {
        uint8_t size;
        s >> size;
        v.resize(size);
        if (size != 0) s.read(MakeWritableByteSpan(v));
    }
};

/**
 * Formatter for the B0_64K type: a two-byte little-endian length followed by
 * that many bytes.
 */
struct Sv2Bytes64KFormatter
{
    template <typename Stream, typename V>
    void Ser(Stream& s, const V& v)
    {
        if (v.size() > 65535) throw std::ios_base::failure("B0_64K length limit exceeded");
        s << static_cast<uint16_t>(v.size());
        if (!v.empty()) s.write(MakeByteSpan(v));
    }

    template <typename Stream, typename V>
    void Unser(Stream& s, V& v)
    {
        uint16_t size;
        s >> size;
        v.resize(size);
        if (size != 0) s.read(MakeWritableByteSpan(v));
    }
};

/**
 * Formatter for the B0_16M type: a three-byte little-endian length followed by
 * that many bytes.
 */
struct Sv2Bytes16MFormatter
{
    template <typename Stream, typename V>
    void Ser(Stream& s, const V& v)
    {
        if (v.size() > 0xffffff) throw std::ios_base::failure("B0_16M length limit exceeded");
        const auto size{static_cast<uint32_t>(v.size())};
        s << static_cast<uint8_t>(size) << static_cast<uint8_t>(size >> 8) << static_cast<uint8_t>(size >> 16);
        if (!v.empty()) s.write(MakeByteSpan(v));
    }

    template <typename Stream, typename V>
    void Unser(Stream& s, V& v)
    {
        u24_t size;
        s >> size;
        v.resize(size[0] | size[1] << 8 | size[2] << 16);
        if (!v.empty()) s.read(MakeWritableByteSpan(v));
    }
};

/** Formatter for the SEQ0_255 type: a one-byte element count followed by the elements. */
struct Sv2Seq255Formatter
{
    template <typename Stream, typename V>
    void Ser(Stream& s, const V& v)
    {
        if (v.size() > 255) throw std::ios_base::failure("SEQ0_255 length limit exceeded");
        s << static_cast<uint8_t>(v.size());
        for (const auto& elem : v) s << elem;
    }
};

/**
 * All the stratum v2 message types handled by the template provider.
 */
enum class Sv2MsgType : uint8_t {
    SETUP_CONNECTION = 0x00,
    SETUP_CONNECTION_SUCCESS = 0x01,
    SETUP_CONNECTION_ERROR = 0x02,
    NEW_TEMPLATE = 0x71,
    SET_NEW_PREV_HASH = 0x72,
    REQUEST_TRANSACTION_DATA = 0x73,
    REQUEST_TRANSACTION_DATA_SUCCESS = 0x74,
    REQUEST_TRANSACTION_DATA_ERROR = 0x75,
    SUBMIT_SOLUTION = 0x76,
    PROPOSE_TEMPLATE = 0x77,
    PROVIDE_MISSING_TRANSACTIONS = 0x78,
    PROPOSE_TEMPLATE_SUCCESS = 0x79,
    PROPOSE_TEMPLATE_ERROR = 0x7a,
    PROVIDE_MISSING_TRANSACTIONS_SUCCESS = 0x7b,
    COINBASE_OUTPUT_CONSTRAINTS = 0x70,
};

static const std::map<Sv2MsgType, std::string> SV2_MSG_NAMES{
    {Sv2MsgType::SETUP_CONNECTION, "SetupConnection"},
    {Sv2MsgType::SETUP_CONNECTION_SUCCESS, "SetupConnectionSuccess"},
    {Sv2MsgType::SETUP_CONNECTION_ERROR, "SetupConnectionError"},
    {Sv2MsgType::NEW_TEMPLATE, "NewTemplate"},
    {Sv2MsgType::SET_NEW_PREV_HASH, "SetNewPrevHash"},
    {Sv2MsgType::REQUEST_TRANSACTION_DATA, "RequestTransactionData"},
    {Sv2MsgType::REQUEST_TRANSACTION_DATA_SUCCESS, "RequestTransactionData.Success"},
    {Sv2MsgType::REQUEST_TRANSACTION_DATA_ERROR, "RequestTransactionData.Error"},
    {Sv2MsgType::SUBMIT_SOLUTION, "SubmitSolution"},
    {Sv2MsgType::PROPOSE_TEMPLATE, "ProposeTemplate"},
    {Sv2MsgType::PROVIDE_MISSING_TRANSACTIONS, "ProvideMissingTransactions"},
    {Sv2MsgType::PROPOSE_TEMPLATE_SUCCESS, "ProposeTemplate.Success"},
    {Sv2MsgType::PROPOSE_TEMPLATE_ERROR, "ProposeTemplate.Error"},
    {Sv2MsgType::PROVIDE_MISSING_TRANSACTIONS_SUCCESS, "ProvideMissingTransactions.Success"},
    {Sv2MsgType::COINBASE_OUTPUT_CONSTRAINTS, "CoinbaseOutputConstraints"},
};

struct Sv2SetupConnectionMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::SETUP_CONNECTION;

    /**
     * Specifies the subprotocol for the new connection. It will always be TemplateDistribution
     * (0x02).
     */
    uint8_t m_protocol;

    /**
     * The minimum protocol version the client supports.
     */
    uint16_t m_min_version;

    /**
     * The maximum protocol version the client supports.
     */
    uint16_t m_max_version;

    /**
     * Flags indicating optional protocol features the client requires for this
     * connection. Each protocol has its own values/flags.
     */
    uint32_t m_required_flags;

    /**
     * ASCII text indicating the hostname or IP address.
     */
    std::string m_endpoint_host;

    /**
     * Connecting port value.
     */
    uint16_t m_endpoint_port;

    /**
     * Vendor name of the connecting device.
     */
    std::string m_vendor;

    /**
     * Hardware version of the connecting device.
     */
    std::string m_hardware_version;

    /**
     * Firmware of the connecting device.
     */
    std::string m_firmware;

    /**
     * Unique identifier of the device as defined by the vendor.
     */
    std::string m_device_id;

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> m_protocol
          >> m_min_version
          >> m_max_version
          >> m_required_flags
          >> Using<Sv2Bytes255Formatter>(m_endpoint_host)
          >> m_endpoint_port
          >> Using<Sv2Bytes255Formatter>(m_vendor)
          >> Using<Sv2Bytes255Formatter>(m_hardware_version)
          >> Using<Sv2Bytes255Formatter>(m_firmware)
          >> Using<Sv2Bytes255Formatter>(m_device_id);
    }
};

/**
 * Set the coinbase outputs data len for the outputs that the client wants to add to the coinbase.
 * The template provider MUST NOT provide NewWork messages which would represent consensus-invalid blocks once this
 * additional size — along with a maximally-sized (100 byte) coinbase field — is added.
 */
struct Sv2CoinbaseOutputConstraintsMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::COINBASE_OUTPUT_CONSTRAINTS;

    /**
     * The maximum additional serialized bytes which the pool will add in coinbase transaction outputs.
     */
    uint32_t m_coinbase_output_max_additional_size;

    /**
     * The maximum additional sigops which the pool will add in coinbase transaction outputs.
     */
    uint16_t m_coinbase_output_max_additional_sigops;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << m_coinbase_output_max_additional_size;
        s << m_coinbase_output_max_additional_sigops;
    };


    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> m_coinbase_output_max_additional_size;
       try {
            // This field was added to the spec in March 2025.
            // SRI roles before v1.3.0 do not provide it.
            s >> m_coinbase_output_max_additional_sigops;
        } catch (...) {
            // Just use the default if it's missing
            m_coinbase_output_max_additional_sigops = 400;
        }
    }
};

/**
 * Response to the SetupConnection message if the server accepts the connection.
 * The client is required to verify the set of feature flags set by the server
 * and act accordingly.
 */
struct Sv2SetupConnectionSuccessMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::SETUP_CONNECTION_SUCCESS;

    /**
     * Selected version proposed by the connecting node that the upstream node supports.
     * This version will be used on the connection for the rest of its life.
     */
    uint16_t m_used_version;

    /**
     * Flags indicating optional protocol features the server requires for this
     * connection. Each protocol has its own values/flags.
     */
    uint32_t m_required_flags;

    explicit Sv2SetupConnectionSuccessMsg(uint16_t used_version, uint32_t required_flags) : m_used_version{used_version}, m_required_flags{required_flags} {};

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << m_used_version
          << m_required_flags;
    }
};

/**
 * Response to the SetupConnection message if the server rejects the connection.
 */
struct Sv2SetupConnectionErrorMsg
{
    static constexpr auto m_msg_type = Sv2MsgType::SETUP_CONNECTION_ERROR;

    /** Flags indicating features causing an error. */
    uint32_t m_flags;

    /**
     * Human-readable error codes.
     */
    std::string m_error_code;

    explicit Sv2SetupConnectionErrorMsg(uint32_t flags, std::string&& error_code) : m_flags{flags}, m_error_code{std::move(error_code)} {};

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << m_flags
          << Using<Sv2Bytes255Formatter>(m_error_code);
    }
};

/**
 * The work template for downstream devices. Can be used for future work or immediate work.
 * The NewTemplate will be matched to a cached block using the template id.
 */
struct Sv2NewTemplateMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::NEW_TEMPLATE;

    /**
     * Server’s identification of the template. Strictly increasing, the current UNIX
     * time may be used in place of an ID.
     */
    uint64_t m_template_id;

    /**
     * True if the template is intended for future SetNewPrevHash message sent on the channel.
     * If False, the job relates to the last sent SetNewPrevHash message on the channel
     * and the miner should start to work on the job immediately.
     */
    bool m_future_template;

    /**
     * Valid header version field that reflects the current network consensus.
     * The general purpose bits (as specified in BIP320) can be freely manipulated
     * by the downstream node. The downstream node MUST NOT rely on the upstream
     * node to set the BIP320 bits to any particular value.
     */
    uint32_t m_version;

    /**
     * The coinbase transaction nVersion field.
     */
    uint32_t m_coinbase_tx_version;

    /**
     * Up to 8 bytes (not including the length byte) which are to be placed at
     * the beginning of the coinbase field in the coinbase transaction.
     */
    CScript m_coinbase_prefix;

    /**
     * The coinbase transaction input’s nSequence field.
     */
    uint32_t m_coinbase_tx_input_sequence;

    /**
     * The value, in satoshis, available for spending in coinbase outputs added
     * by the client. Includes both transaction fees and block subsidy.
     */
    uint64_t m_coinbase_tx_value_remaining;

    /**
     * The number of transaction outputs included in coinbase_tx_outputs.
     */
    uint32_t m_coinbase_tx_outputs_count;

    /**
     * Bitcoin transaction outputs to be included as the last outputs in the coinbase transaction.
     */
    std::vector<CTxOut> m_coinbase_tx_outputs;

    /**
     * The lock_time field in the coinbase transaction.
     */
    uint32_t m_coinbase_tx_locktime;

    /**
     * Merkle path hashes ordered from deepest.
     */
    std::vector<uint256> m_merkle_path;

    Sv2NewTemplateMsg() = default;
    explicit Sv2NewTemplateMsg(const CBlockHeader& header, const CTransactionRef coinbase_tx, std::vector<uint256> coinbase_merkle_path, uint64_t template_id, bool future_template);
    explicit Sv2NewTemplateMsg(const CBlockHeader& header, const node::CoinbaseTx coinbase, std::vector<uint256> coinbase_merkle_path, uint64_t template_id, bool future_template);

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << m_template_id
          << m_future_template
          << m_version
          << m_coinbase_tx_version
          << Using<Sv2Bytes255Formatter>(m_coinbase_prefix)
          << m_coinbase_tx_input_sequence
          << m_coinbase_tx_value_remaining
          << m_coinbase_tx_outputs_count;

        // The coinbase tx outputs are concatenated and serialized as a
        // [B0_64K](https://github.com/stratum-mining/sv2-spec/blob/main/03-Protocol-Overview.md#31-data-types-mapping),
        // which is empty if there are none.
        std::vector<uint8_t> outputs_bytes;
        if (m_coinbase_tx_outputs_count > 0) {
            for (const auto& output : m_coinbase_tx_outputs) {
                VectorWriter{outputs_bytes, outputs_bytes.size(), output};
            }

            LogPrintLevel(BCLog::SV2, BCLog::Level::Trace, "Serialized %zu coinbase output(s), total size: %zu bytes\n",
                          m_coinbase_tx_outputs.size(), outputs_bytes.size());
        }

        s << Using<Sv2Bytes64KFormatter>(outputs_bytes)
          << m_coinbase_tx_locktime
          << Using<Sv2Seq255Formatter>(m_merkle_path);
    }
};

/**
 * When the template provider creates a new valid best block, the template provider
 * MUST immediately send the SetNewPrevHash message. This message can also be used
 * for a future template, indicating the client can begin work on a previously
 * received and cached NewTemplate which contains the same template id.
 */
struct Sv2SetNewPrevHashMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::SET_NEW_PREV_HASH;

    /**
     * The id referenced in a previous NewTemplate message.
     */
    uint64_t m_template_id;

    /**
     * Previous block’s hash, as it must appear in the next block’s header.
     */
    uint256 m_prev_hash;

    /**
     * The nTime field in the block header at which hashing starts, usually the current time
     * when this message was produced. This is not the consensus minimum.
     */
    uint32_t m_ntime_start;

    /**
     * Block header field.
     */
    uint32_t m_nBits;

    /**
     * The maximum double-SHA256 hash value which would represent a valid block.
     * Note that this may be lower than the target implied by nBits in several cases,
     * including weak-block based block propagation.
     */
    uint256 m_target;

    Sv2SetNewPrevHashMsg() = default;
    explicit Sv2SetNewPrevHashMsg(const CBlockHeader& header, uint64_t template_id);

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << m_template_id
          << m_prev_hash
          << m_ntime_start
          << m_nBits
          << m_target;
    }
};

/**
 * The client (usually a Job Negotiator) sends a RequestTransactionData message
 * to the Template Provider asking for the full set of transaction data (excluding
 * the coinbase) in the block and any additional data relevant for validation
 * associated with the template_id.
 */
struct Sv2RequestTransactionDataMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::REQUEST_TRANSACTION_DATA;

    /**
     * The template_id corresponding to a NewTemplate message.
     */
    uint64_t m_template_id;

    Sv2RequestTransactionDataMsg() = default;

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> m_template_id;
    }
};

/**
 * A message for a successful request for transaction data. It contains the full
 * serialized transaction data from a NewTemplate according to the id.
 */
struct Sv2RequestTransactionDataSuccessMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::REQUEST_TRANSACTION_DATA_SUCCESS;

    /**
     * The template_id corresponding to a NewTemplate message.
     */
    uint64_t m_template_id;

    /**
     * Extra data which the Pool may require to validate the work
     */
    std::vector<uint8_t> m_excess_data;

    /**
     * List of full transactions requested by client found in the
     * corresponding template.
     */
    std::vector<CTransactionRef> m_transactions_list;

    Sv2RequestTransactionDataSuccessMsg() = default;

    explicit Sv2RequestTransactionDataSuccessMsg(uint64_t template_id, std::vector<uint8_t>&& excess_data, std::vector<CTransactionRef>&& transactions_list) : m_template_id{template_id}, m_excess_data{excess_data}, m_transactions_list{transactions_list} {};

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << m_template_id
          << Using<Sv2Bytes64KFormatter>(m_excess_data);

        // transactions list is expected to be serialized as a SEQ0_64K[B0_16M].
        s << static_cast<uint16_t>(m_transactions_list.size());
        for (const auto& tx : m_transactions_list) {
            DataStream ss_tx{};
            ss_tx << TX_WITH_WITNESS(*tx);
            s << Using<Sv2Bytes16MFormatter>(ss_tx);
        }
    };
};

/**
 * The error message for the client if the template provider is unable to send
 * the full serialized transaction data.
 */
struct Sv2RequestTransactionDataErrorMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::REQUEST_TRANSACTION_DATA_ERROR;

    /**
     * The template_id corresponding to a NewTemplate/RequestTransactionData message.
     */
    uint64_t m_template_id;

    /**
     * Human-readable error code on why no transaction data has been provided.
     */
    std::string m_error_code;

    explicit Sv2RequestTransactionDataErrorMsg(uint64_t template_id, std::string&& error_code) : m_template_id{template_id}, m_error_code{error_code} {};

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << m_template_id
          << Using<Sv2Bytes255Formatter>(m_error_code);
    }
};

/**
 * The client sends a SubmitSolution after finding a coinbase transaction/nonce
 * pair which double-SHA256 hashes at or below SetNewPrevHash::target. The template provider
 * finds the cached block according to the template id and reconstructs the block with the
 * values from SubmitSolution. The template provider must then propagate the block to the
 * Bitcoin Network.
 */
struct Sv2SubmitSolutionMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::SUBMIT_SOLUTION;

    /**
     * The id referenced in a NewTemplate.
     */
    uint64_t m_template_id;

    /**
     * The version field in the block header. Bits not defined by BIP320 as additional
     * nonce MUST be the same as they appear in the NewWork message, other bits may
     * be set to any value.
     */
    uint32_t m_version;

    /**
     * The nTime field in the block header. This MUST be greater than or equal to
     * the ntime_start field in the latest SetNewPrevHash message. No protocol-level
     * upper bound is imposed; network rules reject a block header nTime too far
     * in the future.
     */
    uint32_t m_ntime;

    /**
     * The nonce field in the header.
     */
    uint32_t m_nonce;

    /**
     * The full serialized coinbase transaction, meeting all the requirements of the NewWork message, above.
     */
    CMutableTransaction m_coinbase_tx;

    Sv2SubmitSolutionMsg() = default;

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> m_template_id >> m_version >> m_ntime >> m_nonce;

        // The coinbase transaction is a B0_64K, which it must fill exactly.
        std::vector<uint8_t> coinbase_tx;
        s >> Using<Sv2Bytes64KFormatter>(coinbase_tx);
        SpanReader tx_reader{coinbase_tx};
        tx_reader >> TX_WITH_WITNESS(m_coinbase_tx);
        if (!tx_reader.empty()) throw std::ios_base::failure("coinbase_tx is shorter than its length");
    }
};

/**
 * A Job Declarator Server asks whether a Custom Job that a miner declared to
 * it would be a consensus-valid block on top of our tip, checking everything
 * except proof-of-work and the merkle root. Only accepted on connections that
 * negotiated REQUIRES_JOB_VALIDATION.
 *
 * https://github.com/stratum-mining/sv2-spec/discussions/239
 */
struct Sv2ProposeTemplateMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::PROPOSE_TEMPLATE;

    /** Identifier for pairing the response. */
    uint32_t m_request_id;

    /** Block header version field, as in DeclareMiningJob.version. */
    uint32_t m_version;

    /**
     * Serialized coinbase up to the extranonce, which ends the scriptSig.
     * As in DeclareMiningJob.coinbase_tx_prefix.
     */
    std::vector<uint8_t> m_coinbase_tx_prefix;

    /** Serialized coinbase from nSequence to the end, as in DeclareMiningJob.coinbase_tx_suffix. */
    std::vector<uint8_t> m_coinbase_tx_suffix;

    /** wtxid of every transaction except the coinbase, in block order. */
    std::vector<Wtxid> m_wtxid_list;

    /** Copied from DeclareMiningJob.excess_data, not used for validation. */
    std::vector<uint8_t> m_excess_data;

    /**
     * Assemble the coinbase as prefix || extranonce || suffix. The scriptSig
     * length encoded in the prefix minus the scriptSig bytes present in it is
     * the extranonce size. Its value is irrelevant: it does not affect any
     * check that skips the merkle root and proof-of-work.
     *
     * @throws std::ios_base::failure if the prefix or suffix is malformed.
     */
    CMutableTransaction Coinbase() const;

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> m_request_id >> m_version;
        s >> Using<Sv2Bytes64KFormatter>(m_coinbase_tx_prefix)
          >> Using<Sv2Bytes64KFormatter>(m_coinbase_tx_suffix);

        uint16_t wtxid_count;
        s >> wtxid_count;
        m_wtxid_list.resize(wtxid_count);
        for (Wtxid& wtxid : m_wtxid_list) {
            s >> wtxid;
        }

        s >> Using<Sv2Bytes64KFormatter>(m_excess_data);
    }
};

/**
 * We do not have some of the transactions in ProposeTemplate.wtxid_list. The
 * request stays pending until the client sends them in
 * ProvideMissingTransactions.Success, or for PENDING_PROPOSAL_TIMEOUT.
 *
 * Same layout as the Job Declaration Protocol message of this name.
 */
struct Sv2ProvideMissingTransactionsMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::PROVIDE_MISSING_TRANSACTIONS;

    /** Identifier of the ProposeTemplate request. */
    uint32_t m_request_id;

    /** Positions in wtxid_list of the transactions we do not have, 0-indexed. */
    std::vector<uint16_t> m_unknown_tx_position_list;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << m_request_id
          << static_cast<uint16_t>(m_unknown_tx_position_list.size());
        for (const uint16_t pos : m_unknown_tx_position_list) {
            s << pos;
        }
    }
};

/**
 * The transactions we asked for in ProvideMissingTransactions. Each must hash
 * to a wtxid at one of the requested positions.
 *
 * Same layout as the Job Declaration Protocol message of this name.
 */
struct Sv2ProvideMissingTransactionsSuccessMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::PROVIDE_MISSING_TRANSACTIONS_SUCCESS;

    /** Identifier of the ProposeTemplate request. */
    uint32_t m_request_id;

    /** Serialized transactions, in any order. */
    std::vector<std::vector<uint8_t>> m_transaction_list;

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> m_request_id;

        // SEQ0_64K[B0_16M]
        uint16_t tx_count;
        s >> tx_count;
        m_transaction_list.resize(tx_count);
        for (std::vector<uint8_t>& tx : m_transaction_list) {
            s >> Using<Sv2Bytes16MFormatter>(tx);
        }
    }
};

/**
 * The proposed block is consensus-valid on our tip. We track it under
 * template_id so the client can later send SubmitSolution for it.
 */
struct Sv2ProposeTemplateSuccessMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::PROPOSE_TEMPLATE_SUCCESS;

    /** Identifier of the ProposeTemplate request. */
    uint32_t m_request_id;

    /**
     * Our identification of the validated template, from the same strictly
     * increasing namespace as NewTemplate.template_id.
     */
    uint64_t m_template_id;

    /** Hash of the tip the template was validated on. */
    uint256 m_prev_hash;

    /**
     * Total transaction fees in the proposed block, in satoshis. Only the
     * validating node can compute this. 0 means unknown.
     */
    uint64_t m_fees;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << m_request_id
          << m_template_id
          << m_prev_hash
          << m_fees;
    }
};

/**
 * The proposed block was not validated.
 */
struct Sv2ProposeTemplateErrorMsg
{
    /**
     * The default message type value for this Stratum V2 message.
     */
    static constexpr auto m_msg_type = Sv2MsgType::PROPOSE_TEMPLATE_ERROR;

    /** Identifier of the ProposeTemplate request. */
    uint32_t m_request_id;

    /**
     * Human-readable error code: the node's BIP22 rejection reason, or one of
     * duplicate-wtxid, bad-cb-decode, duplicate-request-id,
     * unknown-request-id, bad-missing-tx, job-validation-unavailable.
     */
    std::string m_error_code;

    /** The node's more detailed rejection reason, may be empty. */
    std::string m_error_details;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        // The formatters refuse values that do not fit; the node's reasons
        // are not ours to bound, so truncate them.
        const std::string error_code{m_error_code.substr(0, std::numeric_limits<uint8_t>::max())};
        const std::string error_details{m_error_details.substr(0, std::numeric_limits<uint16_t>::max())};
        s << m_request_id
          << Using<Sv2Bytes255Formatter>(error_code)
          << Using<Sv2Bytes64KFormatter>(error_details);
    }
};

/**
 * Header for all stratum v2 messages. Each header must contain the message type,
 * the length of the serialized message and a 2 byte extension field currently
 * not utilised by the template provider.
 */
class Sv2NetHeader
{
public:
    /**
     * Unique identifier of the message.
     */
    Sv2MsgType m_msg_type;

    /**
     * Serialized length of the message.
     */
    uint32_t m_msg_len;

    Sv2NetHeader() = default;
    explicit Sv2NetHeader(Sv2MsgType msg_type, uint32_t msg_len) : m_msg_type{msg_type}, m_msg_len{msg_len} {};

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        // The template provider currently does not use the extension_type field,
        // but the field is still required for all headers.
        uint16_t extension_type = 0;

        u24_t msg_len;
        msg_len[2] = (m_msg_len >> 16) & 0xff;
        msg_len[1] = (m_msg_len >> 8) & 0xff;
        msg_len[0] = m_msg_len & 0xff;

        s << extension_type
          << static_cast<uint8_t>(m_msg_type)
          << msg_len;
    };

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        // Ignore the first 2 bytes (extension type) as the template provider currently doesn't
        // interpret this field.
        s.ignore(2);

        uint8_t msg_type;
        s >> msg_type;
        m_msg_type = static_cast<Sv2MsgType>(msg_type);

        u24_t msg_len_bytes;
        for (unsigned int i = 0; i < sizeof(u24_t); ++i) {
            s >> msg_len_bytes[i];
        }

        m_msg_len = msg_len_bytes[2];
        m_msg_len = m_msg_len << 8 | msg_len_bytes[1];
        m_msg_len = m_msg_len << 8 | msg_len_bytes[0];
    }
};

/**
 * The networked form for all stratum v2 messages, contains a header and a serialized
 * payload from a referenced stratum v2 message.
 */
class Sv2NetMsg
{
public:
    Sv2MsgType m_msg_type;
    std::vector<uint8_t> m_msg;

    explicit Sv2NetMsg(const Sv2MsgType msg_type, const std::vector<uint8_t>&& msg) : m_msg_type{msg_type}, m_msg{msg} {};

    // Unwrap CSerializedNetMsg
    Sv2NetMsg(CSerializedNetMsg&& net_msg)
    {
        Assume(net_msg.m_type == "");
        DataStream ss(MakeByteSpan(net_msg.data));
        Unserialize(ss);
    };

    // Unwrap CNetMessage
    Sv2NetMsg(CNetMessage net_msg)
    {
        Unserialize(net_msg.m_recv);
    };

    operator CSerializedNetMsg()
    {
        CSerializedNetMsg net_msg;
        net_msg.m_type = "";
        DataStream ser;
        Serialize(ser);
        net_msg.data.resize(ser.size());
        std::transform(ser.begin(), ser.end(), net_msg.data.begin(),
                           [](std::byte b) { return static_cast<uint8_t>(b); });
        return net_msg;
    }

    operator CNetMessage()
    {
        DataStream msg;
        Serialize(msg);
        CNetMessage ret{std::move(msg)};
        return ret;
    }

    /**
     * Serializes the message M and sets an Sv2 network header.
     * @throws std::ios_base or std::out_of_range errors.
     */
    template <typename M>
    explicit Sv2NetMsg(const M& msg)
    {
        m_msg_type = msg.m_msg_type;

        // Serialize the sv2 message.
        VectorWriter{m_msg, 0, msg};
    }

    unsigned char* data() { return m_msg.data(); }
    size_t size() { return m_msg.size(); }

    operator Sv2NetHeader()
    {
        Sv2NetHeader hdr;
        hdr.m_msg_type = m_msg_type;
        hdr.m_msg_len = static_cast<uint32_t>(m_msg.size());
        return hdr;
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        uint8_t msg_type;
        s >> msg_type;
        m_msg_type = static_cast<Sv2MsgType>(msg_type);
        m_msg.resize(s.size());
        s.read(MakeWritableByteSpan(m_msg));
    }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << static_cast<uint8_t>(m_msg_type);
        s.write(MakeByteSpan(m_msg));
    }

};

}

/*
 * Extract relevant fields from the dummy coinbase transaction in the template.
 *
 * Extracts only OP_RETURN coinbase outputs, i.e. the witness commitment. If
 * BlockAssembler::CreateNewBlock() is patched to add more OP_RETURN outputs
 * e.g. for merge mining, those will be included. The dummy output that spends
 * the full reward is excluded.
 */
node::CoinbaseTx ExtractCoinbaseTx(const CTransactionRef coinbase_tx);

#endif // BITCOIN_SV2_MESSAGES_H
