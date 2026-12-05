//! Acceptance tests (tester-owned) for #2318 and #2317: NuGet `<PackageReference Update="...">`,
//! `Remove`, metadata scope (`<ItemDefinitionGroup>`/`<Target>`), `<VersionOverride>` precedence
//! and conditional merging, and the per-name `Include`/`Update`/`Condition` state machine.

#![expect(clippy::expect_used, reason = "test code")]

use deps_core::ecosystem::declares_checked_version;
use deps_core::{Dependency, ParseResult, RewriteRestriction, VersionReq};
use deps_nuget::parse_project_file;
use url::Url;

fn project_uri(name: &str) -> Url {
    Url::parse(&format!("file:///project/{name}")).expect("valid uri")
}

#[test]
fn package_reference_update_with_version_attr_and_child_extracts_name_and_version() {
    let _guard = deps_core::fs_probe::snapshot_guard();
    let xml = r#"<Project><ItemGroup>
  <PackageReference Update="Foo" Version="1.0.0" />
  <PackageReference Update="Bar"><Version>2.0.0</Version></PackageReference>
</ItemGroup></Project>"#;

    let res = parse_project_file(xml, &project_uri("App.csproj")).expect("parse");
    assert_eq!(res.dependencies.len(), 2, "{:?}", res.dependencies);
    assert_eq!(
        res.dependencies.first().map(|d| d.name.as_str()),
        Some("Foo")
    );
    assert_eq!(
        res.dependencies
            .first()
            .and_then(|d| d.version_requirement.as_ref().map(VersionReq::as_str)),
        Some("1.0.0")
    );
    assert_eq!(
        res.dependencies.get(1).map(|d| d.name.as_str()),
        Some("Bar")
    );
    assert_eq!(
        res.dependencies
            .get(1)
            .and_then(|d| d.version_requirement.as_ref().map(VersionReq::as_str)),
        Some("2.0.0")
    );
}

#[test]
fn metadata_only_update_remove_and_metadata_scopes_preserve_active_entries() {
    let _guard = deps_core::fs_probe::snapshot_guard();
    let xml = r#"<Project>
  <ItemDefinitionGroup>
    <PackageReference PrivateAssets="all" />
  </ItemDefinitionGroup>
  <Target Name="T">
    <ItemGroup>
      <PackageReference PrivateAssets="all" />
    </ItemGroup>
  </Target>
  <ItemGroup>
    <PackageReference Include="Foo" Version="1.0.0" />
    <PackageReference Update="Foo" PrivateAssets="all" />
    <PackageReference Update="Kept" Version="2.0.0" />
    <PackageReference Include="Pref" Update="Ignored" Version="3.0.0" />
    <PackageReference Remove="RemovedPkg" />
    <PackageReference Update="AlsoRemoved" Remove="true" Version="1.0.0" />
  </ItemGroup>
</Project>"#;

    let res = parse_project_file(xml, &project_uri("App.csproj")).expect("parse");
    assert!(
        res.invalid_declarations().is_empty(),
        "Remove and metadata scopes must emit 0 invalid notices: {:?}",
        res.invalid_declarations()
    );
    let summary: Vec<(&str, Option<&str>)> = res
        .dependencies
        .iter()
        .map(|d| {
            (
                d.name.as_str(),
                d.version_requirement.as_ref().map(VersionReq::as_str),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("Foo", Some("1.0.0")),
            ("Kept", Some("2.0.0")),
            ("Pref", Some("3.0.0")),
        ]
    );
    let foo = res.dependencies.first().expect("Foo");
    assert!(declares_checked_version(foo));
    assert!(foo.rewrite_restriction().is_none());
}

#[test]
fn version_override_unconditional_masks_version_and_conditional_merges_constraints() {
    let _guard = deps_core::fs_probe::snapshot_guard();

    let unconditional = r#"<Project><ItemGroup>
  <PackageReference Include="Foo" Version="1.0.0" VersionOverride="2.0.0" />
</ItemGroup></Project>"#;
    let uncond_res = parse_project_file(unconditional, &project_uri("App.csproj")).expect("parse");
    assert_eq!(uncond_res.dependencies.len(), 1);
    let uncond_dep = uncond_res.dependencies.first().expect("dep");
    assert_eq!(
        uncond_dep
            .version_requirement
            .as_ref()
            .map(VersionReq::as_str),
        Some("2.0.0")
    );
    assert!(uncond_dep.rewrite_restriction().is_none());

    let conditional_with_version = r#"<Project><ItemGroup>
  <PackageReference Include="Foo" Version="1.0.0">
    <VersionOverride Condition="'$(TargetFramework)'=='net8.0'">2.0.0</VersionOverride>
  </PackageReference>
</ItemGroup></Project>"#;
    let merged_res =
        parse_project_file(conditional_with_version, &project_uri("App.csproj")).expect("parse");
    assert_eq!(
        merged_res.dependencies.len(),
        2,
        "{:?}",
        merged_res.dependencies
    );
    let versions: Vec<&str> = merged_res
        .dependencies
        .iter()
        .filter_map(|d| d.version_requirement.as_ref().map(VersionReq::as_str))
        .collect();
    assert_eq!(versions, ["1.0.0", "2.0.0"]);
    for dep in &merged_res.dependencies {
        assert_eq!(
            dep.rewrite_restriction(),
            Some(RewriteRestriction::OneOfMultipleConstraints),
            "{dep:?}"
        );
    }

    let cpm_single_conditional = r#"<Project><ItemGroup>
  <PackageReference Include="Foo">
    <VersionOverride Condition="'$(TargetFramework)'=='net8.0'">2.0.0</VersionOverride>
  </PackageReference>
</ItemGroup></Project>"#;
    let cpm_res =
        parse_project_file(cpm_single_conditional, &project_uri("App.csproj")).expect("parse");
    assert_eq!(cpm_res.dependencies.len(), 1, "{:?}", cpm_res.dependencies);
    let cpm_dep = cpm_res.dependencies.first().expect("cpm dep");
    assert_eq!(
        cpm_dep.version_requirement.as_ref().map(VersionReq::as_str),
        Some("2.0.0")
    );
    assert_eq!(
        cpm_dep.rewrite_restriction(),
        Some(RewriteRestriction::OneOfMultipleConstraints)
    );
}

#[test]
fn per_name_include_update_condition_state_machine() {
    let _guard = deps_core::fs_probe::snapshot_guard();
    let xml = r#"<Project><ItemGroup>
  <PackageReference Include="Foo" Version="1.0.0" />
  <PackageReference Update="foo" Version="2.0.0" />
  <PackageReference Update="Foo" Condition="'$(Configuration)'=='Release'" Version="3.0.0" />
</ItemGroup></Project>"#;

    let res = parse_project_file(xml, &project_uri("App.csproj")).expect("parse");
    assert_eq!(res.dependencies.len(), 3, "{:?}", res.dependencies);

    let first = res.dependencies.first().expect("first");
    let second = res.dependencies.get(1).expect("second");
    let third = res.dependencies.get(2).expect("third");

    assert_eq!(
        first.version_requirement.as_ref().map(VersionReq::as_str),
        Some("1.0.0")
    );
    assert_eq!(
        first.rewrite_restriction(),
        Some(RewriteRestriction::VersionSelector),
        "prior Include demoted by unconditional Update must remain VersionSelector"
    );
    assert!(!declares_checked_version(first));

    assert_eq!(
        second.version_requirement.as_ref().map(VersionReq::as_str),
        Some("2.0.0")
    );
    assert_eq!(
        second.rewrite_restriction(),
        Some(RewriteRestriction::OneOfMultipleConstraints),
        "still-effective unconditional Update must become OneOfMultipleConstraints after conditional Update"
    );

    assert_eq!(
        third.version_requirement.as_ref().map(VersionReq::as_str),
        Some("3.0.0")
    );
    assert_eq!(
        third.rewrite_restriction(),
        Some(RewriteRestriction::OneOfMultipleConstraints)
    );
}
