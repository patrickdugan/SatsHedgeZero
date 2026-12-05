#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#include <cstddef>
#include <filesystem>
#include <vector>

// Reuse the bounded PQSB256 job reader and exact host struct.
#define QSB_HOST_BUILD
#define PQSB_NONCE_LIBRARY
#include "../../pqsb_01/nonce_search.cu"

static id<MTLComputePipelineState> pipeline(id<MTLDevice> device, id<MTLLibrary> lib, NSString *name) {
    NSError *error = nil;
    id<MTLFunction> fn = [lib newFunctionWithName:name];
    if (!fn) die("missing Metal kernel");
    id<MTLComputePipelineState> state = [device newComputePipelineStateWithFunction:fn error:&error];
    if (!state) die(error.localizedDescription.UTF8String);
    return state;
}

static void dispatch(id<MTLCommandBuffer> command, id<MTLComputeCommandEncoder> encoder,
                     id<MTLComputePipelineState> state, uint32_t count) {
    if (!command || !encoder) die("cannot allocate Metal command");
    [encoder setComputePipelineState:state];
    NSUInteger threads = std::min<NSUInteger>(count, state.threadExecutionWidth);
    [encoder dispatchThreads:MTLSizeMake(count, 1, 1) threadsPerThreadgroup:MTLSizeMake(threads, 1, 1)];
    [encoder endEncoding];
    [command commit];
    [command waitUntilCompleted];
    if (command.status != MTLCommandBufferStatusCompleted) die("Metal kernel execution failed");
}

int main(int argc, char **argv) {
    @autoreleasepool {
        if (argc < 4 || argc > 6) die("usage: nonce-worker job nonces count [probes] [ignored cpu threads]");
        char *end = nullptr;
        unsigned long count_arg = strtoul(argv[3], &end, 10);
        if (*end || count_arg < 1 || count_arg > (1u << 24)) die("invalid nonce count");
        uint32_t count = uint32_t(count_arg);
        unsigned long probes_arg = argc > 4 ? strtoul(argv[4], &end, 10) : 0;
        if (*end || probes_arg > 64 || probes_arg > count) die("invalid probe count");
        uint32_t probes = uint32_t(probes_arg);
        NonceJob job{};
        nonce_load(argv[1], &job);
        std::vector<uint8_t> samples(size_t(count) * 32);
        FILE *input = fopen(argv[2], "rb");
        if (!input) die("cannot open nonce samples");
        rd(input, samples.data(), samples.size());
        if (fgetc(input) != EOF) die("trailing nonce samples");
        fclose(input);

        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (!device) die("no Metal device");
        id<MTLCommandQueue> queue = [device newCommandQueue];
        auto library_path = std::filesystem::path(argv[0]).replace_extension(".metallib");
        NSURL *url = [NSURL fileURLWithPath:[NSString stringWithUTF8String:library_path.c_str()]];
        NSError *error = nil;
        id<MTLLibrary> lib = [device newLibraryWithURL:url error:&error];
        if (!lib) die(error.localizedDescription.UTF8String);

        uint64_t layout[] = {sizeof(NonceJob), offsetof(NonceJob, keys), offsetof(NonceJob, ids),
            offsetof(NonceJob, bound), offsetof(NonceJob, floor), offsetof(NonceJob, outputs),
            offsetof(NonceJob, mid), offsetof(NonceJob, blocks), offsetof(NonceJob, hash_at), offsetof(NonceJob, tail)};
        id<MTLBuffer> layout_out = [device newBufferWithLength:sizeof layout options:MTLResourceStorageModeShared];
        if (!layout_out) die("Metal layout allocation failed");
        id<MTLCommandBuffer> layout_command = [queue commandBuffer];
        id<MTLComputeCommandEncoder> layout_encoder = [layout_command computeCommandEncoder];
        [layout_encoder setBuffer:layout_out offset:0 atIndex:0];
        dispatch(layout_command, layout_encoder, pipeline(device, lib, @"pqsb_nonce_layout"), 1);
        if (memcmp(layout, layout_out.contents, sizeof layout)) die("Metal nonce job layout differs from the host");

        constexpr auto shared = MTLResourceStorageModeShared;
        auto scan = pipeline(device, lib, @"pqsb_scan_nonce");
        double begin = now_s();
        id<MTLBuffer> data = [device newBufferWithBytes:&job length:sizeof job options:shared];
        id<MTLBuffer> candidates = [device newBufferWithBytes:samples.data() length:samples.size() options:shared];
        id<MTLBuffer> values = [device newBufferWithLength:size_t(probes ? probes : 1) * (job.h+1) * 32 options:shared];
        uint32_t zero = 0;
        id<MTLBuffer> counter = [device newBufferWithBytes:&zero length:sizeof zero options:shared];
        id<MTLBuffer> hits = [device newBufferWithLength:NONCE_HITS * sizeof(uint32_t) options:shared];
        if (!data || !candidates || !values || !counter || !hits) die("Metal dispatch allocation failed");
        id<MTLCommandBuffer> command = [queue commandBuffer];
        id<MTLComputeCommandEncoder> encoder = [command computeCommandEncoder];
        [encoder setBuffer:data offset:0 atIndex:0];
        [encoder setBuffer:candidates offset:0 atIndex:1];
        [encoder setBytes:&probes length:sizeof probes atIndex:2];
        [encoder setBuffer:values offset:0 atIndex:3];
        [encoder setBuffer:counter offset:0 atIndex:4];
        [encoder setBuffer:hits offset:0 atIndex:5];
        double kernel_begin = now_s();
        dispatch(command, encoder, scan, count);
        double kernel_s = now_s() - kernel_begin;

        uint32_t found = *static_cast<uint32_t *>(counter.contents);
        if (found > NONCE_HITS) die("Metal hit buffer overflow");
        auto hit_positions = static_cast<uint32_t *>(hits.contents);
        for (uint32_t i = 0; i < found; ++i) printf("HIT index=%u\n", hit_positions[i]);
        auto hashes = static_cast<uint64_t *>(values.contents);
        for (uint32_t at = 0; at < probes; ++at) for (uint32_t i = 0; i <= job.h; ++i) {
            auto z = hashes + (size_t(at) * (job.h+1) + i) * 4;
            printf("DIGEST index=%u context=%u value=%016llx%016llx%016llx%016llx\n", at, i,
                static_cast<unsigned long long>(z[3]), static_cast<unsigned long long>(z[2]),
                static_cast<unsigned long long>(z[1]), static_cast<unsigned long long>(z[0]));
        }
        printf("DONE backend=metal searched=%u kernel_seconds=%.9f transfer_and_kernel_seconds=%.9f hits=%u\n",
               count, kernel_s, now_s() - begin, found);
    }
}
