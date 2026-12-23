use deps_core::ConcreteVersion;
use deps_core::lsp_helpers::DependencyFormatter;

fn render<F: DependencyFormatter>(formatter: &F, dep: &F::Dep, version: &ConcreteVersion) {
    let _ = formatter.format_version_replacing_floor_for(dep, version, "^1.0");
}

fn main() {}
