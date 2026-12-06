// Reproduce source-pinned const-char-pointer serialization before changing the
// adapter's attestation-chain namespace derivation. This has no network access.
// c++ -std=c++20 -I "$CHAR_SOURCE/src" tag_probe.cpp -o /tmp/char-tag-probe
// /tmp/char-tag-probe
// Expected for 36a0fa8a88cf4373d00f4a7973d19b223bed6952: 01
#include <streams.h>
#include <cstdio>

int main()
{
    std::vector<unsigned char> bytes;
    VectorWriter writer(bytes, 0);
    const char* tag = "CHAR/attestation-chain-id/v1";
    writer << tag;
    for (auto value : bytes) std::printf("%02x", value);
    std::printf("\n");
    return bytes == std::vector<unsigned char>{1} ? 0 : 1;
}
