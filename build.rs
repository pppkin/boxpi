// Build the GPU smoke helper next to the crate's build artefacts. If the
// toolchain/headers are missing we degrade to "probe will SKIP" instead of
// failing the whole build.
fn main() {
    let target = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    match target.as_str() {
        "linux" => {
            // Linux helper: Vulkan compute + EGL offscreen render.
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
        "macos" => {
            // macOS helpers: Metal compute + offscreen render, AppKit window +
            // own-view PNG readback. Built with the system clang; if the Metal
            // SDK or AppKit is unavailable, degrade to probe SKIP.
            let out = std::env::var("OUT_DIR").expect("OUT_DIR");
            println!("cargo:rerun-if-changed=tools/macos_gpu_smoke.m");
            println!("cargo:rerun-if-changed=tools/macos_gui_smoke.m");
            let build = |src: &str, bin: &str, frameworks: &[&str]| -> bool {
                let mut cmd = std::process::Command::new("clang");
                cmd.args(["-fobjc-arc", "-O2", src, "-o", &format!("{out}/{bin}")]);
                for f in frameworks {
                    cmd.args(["-framework", f]);
                }
                cmd.status().map(|s| s.success()).unwrap_or(false)
            };
            let gpu = build(
                "tools/macos_gpu_smoke.m",
                "boxpi-gpu-smoke",
                &["Foundation", "Metal"],
            );
            let gui = build(
                "tools/macos_gui_smoke.m",
                "boxpi-gui-smoke",
                &["Foundation", "AppKit"],
            );
            if !gpu || !gui {
                println!(
                    "cargo:warning=macOS smoke helper not built (missing clang / Metal or AppKit SDK) -> probe will SKIP"
                );
            }
        }
        _ => {}
    }
}
