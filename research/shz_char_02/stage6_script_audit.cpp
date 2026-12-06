// Verify the captured private-regtest transaction with the source-pinned Core
// interpreter and its recorded prevouts. No daemon, wallet or signing key.
#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <streams.h>
#include <util/strencodings.h>

#include <charconv>
#include <iomanip>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string_view>

namespace {
constexpr unsigned FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT;

std::vector<unsigned char> Hex(std::string_view text)
{
    if (!IsHex(text)) throw std::runtime_error("malformed hex");
    return ParseHex(text);
}

CAmount Satoshis(std::string_view text)
{
    CAmount amount;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), amount);
    if (error != std::errc{} || end != text.data() + text.size() || !MoneyRange(amount)) {
        throw std::runtime_error("malformed prevout amount");
    }
    return amount;
}

ScriptError Check(const CMutableTransaction& tx, unsigned index, const std::vector<CTxOut>& spent)
{
    PrecomputedTransactionData cache;
    cache.Init(tx, std::vector<CTxOut>{spent}, true);
    ScriptError status;
    const MutableTransactionSignatureChecker checker{
        &tx, index, spent.at(index).nValue, cache, MissingDataBehavior::FAIL,
    };
    const auto& input = tx.vin.at(index);
    const bool ok = VerifyScript(input.scriptSig, spent.at(index).scriptPubKey,
                                 &input.scriptWitness, FLAGS, checker, &status);
    if (ok != (status == SCRIPT_ERR_OK)) throw std::runtime_error("inconsistent Core verdict");
    return status;
}

void PrintStatus(ScriptError status)
{
    std::cout << std::quoted(ScriptErrorString(status));
}
} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc != 9) {
            throw std::runtime_error(
                "usage: stage6-script-audit rawtx script0 sats0 script1 sats1 script2 sats2 proof-sha256");
        }
        const auto raw = Hex(argv[1]);
        DataStream stream{std::span{raw}};
        const CMutableTransaction original{deserialize, TX_WITH_WITNESS, stream};
        if (!stream.empty() || original.vin.size() != 3 || original.vout.size() != 3) {
            throw std::runtime_error("expected the exact three-input Stage 6 profile");
        }
        std::vector<CTxOut> spent;
        for (int i = 2; i < 8; i += 2) {
            const auto script = Hex(argv[i]);
            if (script.size() != 34 || script[0] != OP_1 || script[1] != 32) {
                throw std::runtime_error("expected a P2TR prevout");
            }
            spent.emplace_back(Satoshis(argv[i + 1]), CScript{script.begin(), script.end()});
        }
        const auto proof_digest = Hex(argv[8]);
        if (proof_digest.size() != 32) throw std::runtime_error("wrong proof digest length");
        const auto& witness = original.vin[2].scriptWitness.stack;
        if (witness.size() != 4 || witness[0].size() != 64 || witness[1].size() != 72 ||
            witness[3].size() != 97) {
            throw std::runtime_error("unexpected assertion leaf or control block");
        }

        auto added_leaf = original;
        // The candidate need not be a verifier. The committed root rejects
        // any change to the revealed leaf before evaluating its opcodes.
        added_leaf.vin[2].scriptWitness.stack[2].push_back(OP_NOP);
        auto added_item = original;
        auto& stack = added_item.vin[2].scriptWitness.stack;
        stack.insert(stack.begin(), proof_digest);

        const auto a = Check(original, 0, spent);
        const auto b = Check(original, 1, spent);
        const auto c = Check(original, 2, spent);
        const auto changed_leaf = Check(added_leaf, 2, spent);
        const auto extra_proof_item = Check(added_item, 2, spent);
        const auto exact = CTransaction{original};
        std::cout << "{\"txid\":" << std::quoted(exact.GetHash().GetHex())
                  << ",\"wtxid\":" << std::quoted(exact.GetWitnessHash().GetHex())
                  << ",\"script_flags\":" << FLAGS << ",\"original_inputs\":[";
        PrintStatus(a);
        std::cout << ",";
        PrintStatus(b);
        std::cout << ",";
        PrintStatus(c);
        std::cout << "],\"changed_tapleaf_using_original_control_block\":";
        PrintStatus(changed_leaf);
        std::cout << ",\"added_proof_digest_witness_item\":";
        PrintStatus(extra_proof_item);
        std::cout << "}\n";

        return !(a == SCRIPT_ERR_OK && b == SCRIPT_ERR_OK && c == SCRIPT_ERR_OK &&
                 changed_leaf == SCRIPT_ERR_WITNESS_PROGRAM_MISMATCH &&
                 extra_proof_item != SCRIPT_ERR_OK);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
