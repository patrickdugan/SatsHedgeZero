#include <openssl/sha.h>
#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <vector>

using Word = std::uint64_t;
using Bytes = std::vector<unsigned char>;
using Code = std::vector<std::uint32_t>;
constexpr Word code_base = 0x1000;
constexpr Word memory_size = 1 << 24;
constexpr Word cycle_limit = Word{1} << 36;
static_assert(std::endian::native == std::endian::little);

Code read_code(const char* path) {
    std::ifstream file(path);
    Code words;
    std::uint32_t instruction;
    while (file >> std::hex >> instruction) words.push_back(instruction);
    if (words.empty()) throw std::runtime_error(path);
    return words;
}

std::int64_t signed_bits(Word value, unsigned bits) {
    const Word sign = Word{1} << (bits - 1);
    return static_cast<std::int64_t>((value ^ sign) - sign);
}

struct Outcome {
    Word status;
    Word cycles;
    Word calls;
    Word compressions;
};

Outcome run(const Code& code, Bytes& memory) {
    std::array<Word, 32> reg{};
    reg[2] = memory_size;
    Word pc = code_base;
    Word cycles = 0;
    Word calls = 0;
    Word compressions = 0;
    auto bytes = [&](Word address, Word width) {
        if (address >= memory_size || width > memory_size - address)
            throw std::runtime_error("invalid memory address");
        return memory.data() + address;
    };
    while (cycles < cycle_limit) {
        if ((pc & 3) || pc < code_base || (pc - code_base) / 4 >= code.size())
            throw std::runtime_error("invalid instruction address");
        const Word w = code[(pc - code_base) / 4];
        const auto rd = (w >> 7) & 31;
        const auto f3 = (w >> 12) & 7;
        const auto a = reg[(w >> 15) & 31];
        const auto b = reg[(w >> 20) & 31];
        const auto f7 = (w >> 25);
        const auto imm = signed_bits(w >> 20, 12);
        Word next = pc + 4;
        ++cycles;
        switch (w & 127) {
        case 0x03: {
            if (f3 != 3 && f3 != 4 && f3 != 5)
                throw std::runtime_error("load width");
            const size_t width = (f3 == 3) ? 8 : (f3 == 4) ? 1 : 2;
            Word value = 0;
            std::memcpy(&value, bytes(a + imm, width), width);
            reg[rd] = value;
            break;
        }
        case 0x13:
            switch (f3) {
            case 0: reg[rd] = a + imm; break;
            case 1: reg[rd] = a << ((w >> 20) & 63); break;
            case 4: reg[rd] = a ^ imm; break;
            case 5: reg[rd] = a >> ((w >> 20) & 63); break;
            case 6: reg[rd] = a | imm; break;
            case 7: reg[rd] = a & imm; break;
            default: throw std::runtime_error("op-imm function");
            }
            break;
        case 0x23: {
            if (f3 != 0 && f3 != 1 && f3 != 3)
                throw std::runtime_error("store width");
            const auto immediate = signed_bits((f7 << 5) | rd, 12);
            const size_t width = Word{1} << f3;
            std::memcpy(bytes(a + immediate, width), &b, width);
            break;
        }
        case 0x33:
            if (f7 == 1) {
                cycles += 3;
                switch (f3) {
                case 0: reg[rd] = a * b; break;
                case 5: reg[rd] = b ? a / b : ~Word{0}; break;
                case 7: reg[rd] = b ? a % b : a; break;
                default: throw std::runtime_error("multiply/divide function");
                }
            } else {
                switch (f3) {
                case 0: reg[rd] = f7 ? a - b : a + b; break;
                case 1: reg[rd] = a << (b & 63); break;
                case 5: reg[rd] = a >> (b & 63); break;
                case 6: reg[rd] = a | b; break;
                case 7: reg[rd] = a & b; break;
                default: throw std::runtime_error("arithmetic function");
                }
            }
            break;
        case 0x37: reg[rd] = signed_bits(w & 0xfffff000, 32); break;
        case 0x63: {
            const Word offset = ((w >> 31) << 12) | (((w >> 7) & 1) << 11)
                | (((w >> 25) & 63) << 5) | (((w >> 8) & 15) << 1);
            bool take;
            switch (f3) {
            case 0: take = a == b; break;
            case 1: take = a != b; break;
            case 4: take = std::int64_t(a) < std::int64_t(b); break;
            case 5: take = std::int64_t(a) >= std::int64_t(b); break;
            case 6: take = a < b; break;
            case 7: take = a >= b; break;
            default: throw std::runtime_error("branch function");
            }
            if (take) next = pc + signed_bits(offset, 13);
            break;
        }
        case 0x67:
            reg[rd] = next;
            next = (a + imm) & ~Word{1};
            break;
        case 0x6f: {
            const Word offset = ((w >> 31) << 20) | (((w >> 12) & 255) << 12)
                | (((w >> 20) & 1) << 11) | (((w >> 21) & 1023) << 1);
            reg[rd] = next;
            next = pc + signed_bits(offset, 21);
            break;
        }
        case 0x73: {
            if (w != 0x73) throw std::runtime_error("unknown system instruction");
            if (reg[5] == 1) return {reg[10], cycles, calls, compressions};
            if (reg[5] != 0) throw std::runtime_error("unknown syscall");
            const Word input = reg[10];
            const Word size = reg[11];
            const Word output = reg[12];
            if (size == 0 || (size & 63) || (input & 7) || (output & 7))
                throw std::runtime_error("invalid HASH arguments");
            std::array<unsigned char, 32> digest;
            SHA256(bytes(input, size), size, digest.data());
            std::memcpy(bytes(output, digest.size()), digest.data(), digest.size());
            ++calls;
            compressions += size / 64;
            cycles += 130 * (size / 64) - 1;
            break;
        }
        default: throw std::runtime_error("unknown instruction");
        }
        reg[0] = 0;
        pc = next;
    }
    throw std::runtime_error("cycle limit");
}

void dump(const char* name, const unsigned char* value, size_t size) {
    std::cout << name << '=';
    for (size_t i = 0; i < size; ++i)
        std::cout << std::hex << std::setfill('0') << std::setw(2) << unsigned(value[i]);
    std::cout << std::dec << '\n';
}

Outcome report(const char* name, const Code& code, Bytes& memory) {
    auto start = std::chrono::steady_clock::now();
    auto outcome = run(code, memory);
    auto end = std::chrono::steady_clock::now();
    std::cout << name << " status=" << outcome.status
              << " cycles=" << outcome.cycles << " calls=" << outcome.calls
              << " compressions=" << outcome.compressions << " ms="
              << std::chrono::duration<double, std::milli>(end - start).count() << '\n';
    return outcome;
}

int main() {
    auto keygen = read_code("keygen.words");
    auto sign = read_code("sign.words");
    auto verify = read_code("verify.words");
    Bytes keygen_memory(memory_size);
    Bytes sign_memory(memory_size);
    Bytes verify_memory(memory_size);
    for (size_t i = 0; i < 32; ++i) {
        keygen_memory[i] = sign_memory[i] = i;
        sign_memory[48 + i] = verify_memory[48 + i] = 32 + i;
    }
    std::cout << "program_bytes=" << 4 * (keygen.size() + sign.size() + verify.size()) << '\n';
    if (report("keygen", keygen, keygen_memory).status != 0) return 1;
    std::memcpy(verify_memory.data() + 32, keygen_memory.data() + 32, 16);
    dump("pk", verify_memory.data() + 32, 16);
    if (report("sign", sign, sign_memory).status != 0) return 1;
    constexpr size_t signature_size = (184 * 129 + 16 * 8 + 120) / 8;
    std::cout << "signature_bytes=" << signature_size << '\n';
    std::array<unsigned char, 32> digest;
    SHA256(sign_memory.data() + 80, signature_size, digest.data());
    dump("signature_sha256", digest.data(), digest.size());
    std::memcpy(verify_memory.data() + 80, sign_memory.data() + 80, signature_size);
    Bytes wrong_message = verify_memory;
    Bytes wrong_signature = verify_memory;
    wrong_message[48] ^= 1;
    wrong_signature[100] ^= 1;
    if (report("verify", verify, verify_memory).status != 0) return 1;
    if (report("verify_mutated_message", verify, wrong_message).status == 0) return 1;
    if (report("verify_mutated_signature", verify, wrong_signature).status == 0) return 1;
}
