use deps_core::ConcreteVersion;
use deps_core::lsp_helpers::PackageRendering;

fn render<F: PackageRendering>(formatter: &F, version: &ConcreteVersion) {
    let _ = formatter.format_version_exact_pin_replacing(version, "^1.0");
}

fn main() {}
