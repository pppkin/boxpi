// Build the GPU smoke helper next to the crate's build artefacts. If the
// toolchain/headers are missing we degrade to "probe will SKIP" instead of
// failing the whole build.
fn main() {
    println!("cargo:rerun-if-changed=tools/gpu_smoke.c");
    println!("cargo:rerun-if-changed=tools/compute_spv.h");
    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    let bin = format!("{out}/boxpi-gpu-smoke");
    let ok = std::process::Command::new("cc")
        .args(["tools/gpu_smoke.c", "-O2", "-o", &bin])
        .args(["-lvulkan", "-lEGL", "-lGL"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        println!(
            "cargo:warning=gpu smoke helper not built (missing cc / EGL / Vulkan headers) -> probe will SKIP"
        );
    }
}
