// macOS practical GPU smoke test: Metal compute + offscreen render.
// Compiled by build.rs with clang (Foundation + Metal frameworks).
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>

static int fail(NSString *msg, int code) {
    fprintf(stderr, "%s\n", msg.UTF8String);
    return code;
}

int main(void) {
    @autoreleasepool {
        id<MTLDevice> dev = MTLCreateSystemDefaultDevice();
        if (!dev) {
            fprintf(stderr, "gpu: no device\n");
            return 2;
        }
        printf("gpu-device: %s\n", dev.name.UTF8String);

        const char *srcC =
            "#include <metal_stdlib>\n"
            "using namespace metal;\n"
            "kernel void add(device const float *a [[buffer(0)]],\n"
            "                device const float *b [[buffer(1)]],\n"
            "                device float *out [[buffer(2)]],\n"
            "                uint id [[thread_position_in_grid]]) {\n"
            "    out[id] = a[id] + b[id];\n"
            "}\n";
        NSString *src = [NSString stringWithUTF8String:srcC];
        NSError *err = nil;
        id<MTLLibrary> lib = [dev newLibraryWithSource:src options:nil error:&err];
        if (!lib) {
            return fail([NSString stringWithFormat:@"gpu-compute: library error %@", err], 3);
        }
        id<MTLFunction> fn = [lib newFunctionWithName:@"add"];
        id<MTLComputePipelineState> pipe = [dev newComputePipelineStateWithFunction:fn error:&err];
        if (!pipe) {
            return fail([NSString stringWithFormat:@"gpu-compute: pipeline error %@", err], 3);
        }
        id<MTLCommandQueue> queue = [dev newCommandQueue];
        if (!queue) {
            return fail(@"gpu-compute: no command queue", 3);
        }

        const NSUInteger n = 16;
        id<MTLBuffer> a = [dev newBufferWithLength:n * sizeof(float) options:MTLResourceStorageModeShared];
        id<MTLBuffer> b = [dev newBufferWithLength:n * sizeof(float) options:MTLResourceStorageModeShared];
        id<MTLBuffer> out = [dev newBufferWithLength:n * sizeof(float) options:MTLResourceStorageModeShared];
        float *pa = (float *)a.contents;
        float *pb = (float *)b.contents;
        for (NSUInteger i = 0; i < n; i++) { pa[i] = (float)i; pb[i] = (float)(i * 2); }

        id<MTLCommandBuffer> cb = [queue commandBuffer];
        id<MTLComputeCommandEncoder> enc = [cb computeCommandEncoder];
        [enc setComputePipelineState:pipe];
        [enc setBuffer:a offset:0 atIndex:0];
        [enc setBuffer:b offset:0 atIndex:1];
        [enc setBuffer:out offset:0 atIndex:2];
        [enc dispatchThreads:MTLSizeMake(n, 1, 1) threadsPerThreadgroup:MTLSizeMake(16, 1, 1)];
        [enc endEncoding];
        [cb commit];
        [cb waitUntilCompleted];
        if (cb.error) {
            return fail([NSString stringWithFormat:@"gpu-compute: command buffer error %@", cb.error], 3);
        }
        float *po = (float *)out.contents;
        BOOL computeOk = YES;
        for (NSUInteger i = 0; i < n; i++) {
            if (po[i] != (float)(i * 3)) computeOk = NO;
        }
        printf("gpu-compute: %s out0=%.1f out15=%.1f\n",
               computeOk ? "ok" : "wrong-result", po[0], po[15]);
        if (!computeOk) return fail(@"gpu-compute: wrong result", 3);

        // Offscreen render pass: clear an 8x8 rgba8 texture and read a pixel back.
        MTLTextureDescriptor *td = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:MTLPixelFormatRGBA8Unorm
                                                                                      width:8
                                                                                     height:8
                                                                                  mipmapped:NO];
        td.usage = MTLTextureUsageRenderTarget | MTLTextureUsageShaderRead;
        td.storageMode = MTLStorageModeShared;
        id<MTLTexture> tex = [dev newTextureWithDescriptor:td];
        if (!tex) return fail(@"gpu-offscreen: no texture", 4);
        MTLRenderPassDescriptor *rp = [MTLRenderPassDescriptor renderPassDescriptor];
        rp.colorAttachments[0].texture = tex;
        rp.colorAttachments[0].loadAction = MTLLoadActionClear;
        rp.colorAttachments[0].storeAction = MTLStoreActionStore;
        rp.colorAttachments[0].clearColor = MTLClearColorMake(0.1, 0.2, 0.3, 1.0);
        id<MTLCommandBuffer> cb2 = [queue commandBuffer];
        id<MTLRenderCommandEncoder> rend = [cb2 renderCommandEncoderWithDescriptor:rp];
        [rend endEncoding];
        [cb2 commit];
        [cb2 waitUntilCompleted];
        if (cb2.error) {
            return fail([NSString stringWithFormat:@"gpu-offscreen: command buffer error %@", cb2.error], 4);
        }
        uint8_t px[4] = {0, 0, 0, 0};
        [tex getBytes:px bytesPerRow:8 * 4 fromRegion:MTLRegionMake2D(4, 4, 1, 1) mipmapLevel:0];
        BOOL renderOk = px[0] > 0 && px[1] > 0 && px[2] > 0 && px[3] == 255;
        printf("gpu-offscreen: %s pixel=(%u,%u,%u,%u)\n",
               renderOk ? "ok" : "wrong-result", px[0], px[1], px[2], px[3]);
        if (!renderOk) return fail(@"gpu-offscreen: wrong pixel", 4);
        return 0;
    }
}
