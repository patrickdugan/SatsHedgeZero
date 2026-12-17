use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=cuda/whir_gpu.cu");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let obj_path = out_dir.join("whir_gpu.o");
    let lib_path = out_dir.join("libwhir_gpu.a");

    let nvcc = env::var("NVCC").unwrap_or_else(|_| "/usr/local/cuda/bin/nvcc".to_owned());
    let arch = env::var("CUDA_ARCH").unwrap_or_else(|_| "sm_120".to_owned());

    let status = Command::new(&nvcc)
        .args([
            "-O3",
            &format!("-arch={arch}"),
            "--use_fast_math",
            "-Xcompiler",
            "-fPIC",
            "-c",
            "cuda/whir_gpu.cu",
            "-o",
        ])
        .arg(&obj_path)
        .status()
        .expect("failed to invoke nvcc");
    assert!(status.success(), "nvcc compilation failed");

    let status = Command::new("ar")
        .args(["rcs"])
        .arg(&lib_path)
        .arg(&obj_path)
        .status()
        .expect("failed to invoke ar");
    assert!(status.success(), "ar static archive failed");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=whir_gpu");
    println!("cargo:rustc-link-search=native=/usr/local/cuda/lib64");
    println!("cargo:rustc-link-lib=dylib=cudart");
    println!("cargo:rustc-link-lib=dylib=stdc++");
}
