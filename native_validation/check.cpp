#include "configscriptpolicy.h"
#include "policy/policy.h"
#include "primitives/transaction.h"
#include "script/interpreter.h"
#include "script/script_error.h"
#include "script/script_flags.h"
#include "streams.h"
#include "taskcancellation.h"
#include "univalue.h"
#include "utilstrencodings.h"
#include "version.h"

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
const UniValue& required(const UniValue& value, const std::string& name) {
    const auto& field = value[name];
    if (field.isNull()) throw std::invalid_argument("Missing field: " + name);
    return field;
}

std::vector<uint8_t> bytes(const UniValue& value, const std::string& name) {
    const auto str = required(value, name).get_str();
    if ((str.size() & 1) || (!str.empty() && !IsHex(str)))
        throw std::invalid_argument("Non-canonical hex: " + name);
    return ParseHex(str);
}

UniValue check(const UniValue& value) {
    UniValue result(UniValue::VOBJ);
    result.pushKV("id", required(value, "id").get_str());
    result.pushKV("upstream_commit", HASHSYNC_BSV_COMMIT);
    const auto raw = bytes(value, "tx_hex");
    const auto locking = bytes(value, "locking_script_hex");
    const auto input_number = required(value, "input_index").get_int64();
    const auto amount = required(value, "amount").get_int64();
    if (amount < 0) throw std::invalid_argument("Negative input amount");
    const auto era_name = required(value, "era").get_str();
    if (era_name != "genesis" && era_name != "chronicle")
        throw std::invalid_argument("era must be genesis or chronicle");
    const auto era = era_name == "chronicle" ? ProtocolEra::PostChronicle : ProtocolEra::PostGenesis;
    const bool policy = value["policy"].isNull() ? false : value["policy"].get_bool();
    uint32_t flags = policy ? StandardScriptVerifyFlags(era)
        : (era == ProtocolEra::PostChronicle ? POST_CHRONICLE_MANDATORY_SCRIPT_VERIFY_FLAGS
                                             : PRE_CHRONICLE_MANDATORY_SCRIPT_VERIFY_FLAGS);
    flags |= SCRIPT_GENESIS | SCRIPT_ENABLE_SIGHASH_FORKID | InputScriptVerifyFlags(era, era);
    if (era == ProtocolEra::PostChronicle) flags |= SCRIPT_CHRONICLE;

    CDataStream stream(raw, SER_NETWORK, PROTOCOL_VERSION);
    const CTransaction transaction(deserialize, stream);
    if (!stream.empty()) throw std::invalid_argument("Trailing transaction bytes");
    if (input_number < 0 || static_cast<uint64_t>(input_number) >= transaction.vin.size())
        throw std::invalid_argument("Input index out of range");
    const auto input_index = static_cast<unsigned int>(input_number);
    const ConfigScriptPolicy config;
    const auto params = make_verify_script_params(config, flags, !policy);
    const PrecomputedTransactionData precomputed(transaction);
    const TransactionSignatureChecker checker(&transaction, input_index, Amount(amount), precomputed);
    const auto cancellation = task::CCancellationSource::Make();
    const CScript script(locking.begin(), locking.end());
    const auto start = std::chrono::steady_clock::now();
    const auto error = VerifyScript(params, cancellation->GetToken(),
        transaction.vin[input_index].scriptSig, script, flags, checker);
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now() - start).count();
    const bool valid = error.has_value() && error.value() == SCRIPT_ERR_OK;
    result.pushKV("valid", UniValue(valid));
    result.pushKV("script_error", error.has_value() ? ScriptErrorString(error.value()) : "CANCELLED");
    result.pushKV("flags", static_cast<uint64_t>(flags));
    result.pushKV("era", era_name);
    result.pushKV("policy", UniValue(policy));
    result.pushKV("transaction_bytes", static_cast<uint64_t>(raw.size()));
    result.pushKV("locking_script_bytes", static_cast<uint64_t>(locking.size()));
    result.pushKV("unlocking_script_bytes", static_cast<uint64_t>(transaction.vin[input_index].scriptSig.size()));
    result.pushKV("verify_microseconds", static_cast<int64_t>(elapsed));
    UniValue limits(UniValue::VOBJ);
    limits.pushKV("max_ops", params.EvalScriptParams().MaxOpsPerScript());
    limits.pushKV("max_number_bytes", static_cast<uint64_t>(params.EvalScriptParams().MaxScriptNumLength()));
    limits.pushKV("max_script_bytes", params.EvalScriptParams().MaxScriptSize());
    limits.pushKV("max_stack_memory_bytes", params.MaxStackMemoryUsage());
    result.pushKV("limits", limits);
    if (!value["script_code_hex"].isNull()) {
        const auto sc = bytes(value, "script_code_hex");
        const CScript script_code(sc.begin(), sc.end());
        const auto digest = SignatureHashBIP143(script_code, transaction, input_index,
            SigHashType(0x41), Amount(amount), &precomputed);
        result.pushKV("native_sighash_hex", HexStr(digest.begin(), digest.end()));
        if (!value["expected_sighash_hex"].isNull()) {
            const auto expected = bytes(value, "expected_sighash_hex");
            const bool equal = expected.size() == 32 &&
                std::equal(expected.begin(), expected.end(), digest.begin());
            result.pushKV("digest_matches_expectation", UniValue(equal));
        }
    } else if (!value["expected_sighash_hex"].isNull()) {
        throw std::invalid_argument("expected_sighash_hex requires script_code_hex");
    }
    if (!value["expect_valid"].isNull())
        result.pushKV("matches_expectation", UniValue(valid == value["expect_valid"].get_bool()));
    return result;
}
}

int main() {
    std::string line;
    bool matched = true;
    size_t count = 0;
    while (std::getline(std::cin, line)) {
        if (line.empty()) continue;
        ++count;
        UniValue result(UniValue::VOBJ);
        try {
            if (line.size() > 32 * 1024 * 1024) throw std::invalid_argument("Fixture exceeds 32 MiB JSON limit");
            UniValue value;
            if (!value.read(line) || !value.isObject()) throw std::invalid_argument("Expected JSON object");
            result = check(value);
            if (!result["matches_expectation"].isNull() && !result["matches_expectation"].get_bool()) matched = false;
            if (!result["digest_matches_expectation"].isNull() && !result["digest_matches_expectation"].get_bool()) matched = false;
        } catch (const std::exception& error) {
            result.pushKV("harness_error", error.what());
            matched = false;
        }
        std::cout << result.write() << '\n';
    }
    if (!count) { std::cerr << "No fixtures provided\n"; return 2; }
    return matched ? 0 : 1;
}
