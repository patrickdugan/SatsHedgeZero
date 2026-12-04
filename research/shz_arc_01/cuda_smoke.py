"""Exercise one CUDA device's driver and memory copies without a prover kernel."""

import ctypes as ct
import hashlib
import json
import platform
import sys


def probe():
    cuda = ct.WinDLL("nvcuda.dll") if sys.platform == "win32" else ct.CDLL("libcuda.so.1")
    integer, size, handle, device_ptr = ct.c_int, ct.c_size_t, ct.c_void_p, ct.c_uint64

    def call(name, types, *args):
        fn = getattr(cuda, name)
        fn.argtypes = types
        fn.restype = integer
        status = fn(*args)
        if status != 0:
            raise RuntimeError(f"{name} returned CUDA status {status}")

    device, version = integer(), integer()
    name = ct.create_string_buffer(128)
    call("cuInit", (ct.c_uint,), 0)
    call("cuDeviceGet", (ct.POINTER(integer), integer), ct.byref(device), 0)
    call("cuDeviceGetName", (handle, integer, integer), name, len(name), device)
    call("cuDriverGetVersion", (ct.POINTER(integer),), ct.byref(version))

    context = handle()
    call("cuDevicePrimaryCtxRetain", (ct.POINTER(handle), integer), ct.byref(context), device)
    try:
        call("cuCtxSetCurrent", (handle,), context)
        free, total = size(), size()
        call("cuMemGetInfo_v2", (ct.POINTER(size), ct.POINTER(size)), ct.byref(free), ct.byref(total))

        data = hashlib.shake_256(b"SHZ-ARC-01 CUDA memory probe v1").digest(16 * 1024 * 1024)
        returned = ct.create_string_buffer(len(data))
        address = device_ptr()
        call("cuMemAlloc_v2", (ct.POINTER(device_ptr), size), ct.byref(address), len(data))
        try:
            call("cuMemcpyHtoD_v2", (device_ptr, handle, size), address, data, len(data))
            call("cuMemcpyDtoH_v2", (handle, device_ptr, size), returned, address, len(data))
        finally:
            call("cuMemFree_v2", (device_ptr,), address)
        if returned.raw != data:
            raise RuntimeError("CUDA device round trip changed the payload")
    finally:
        call("cuCtxSetCurrent", (handle,), None)
        call("cuDevicePrimaryCtxRelease_v2", (integer,), device)

    return {
        "scope": "CUDA driver memory-copy smoke test",
        "platform": platform.platform(),
        "device": name.value.decode("utf-8"),
        "cuda_driver_api_version": version.value,
        "cuda_allocatable_total_bytes_reported": total.value,
        "cuda_free_bytes_before_copy_reported": free.value,
        "round_trip_bytes": len(data),
        "round_trip_sha256": hashlib.sha256(data).hexdigest(),
        "prover_kernel_executed": False,
        "verified": True,
    }


if __name__ == "__main__":
    print(json.dumps(probe(), indent=2))
