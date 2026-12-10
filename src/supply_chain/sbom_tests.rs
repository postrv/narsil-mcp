use super::*;
use serde_json::{json, Value};
use tempfile::TempDir;

fn write(root: &Path, path: &str, content: &str) {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

fn inventory(dir: &TempDir, format: SbomFormat) -> Value {
    let report = SupplyChainAnalyzer::new()
        .generate_sbom(dir.path(), "app", "1.0", format, true)
        .unwrap();
    serde_json::from_str(&report).unwrap()
}

#[test]
fn nested_packages_preserve_versions_origins_and_ignore_rules() {
    let dir = TempDir::new().unwrap();
    for (name, version) in [("a", "1.0.0"), ("b", "1.0.0"), ("c", "2.0.0")] {
        write(
            dir.path(),
            &format!("{name}/package.json"),
            r#"{"dependencies":{"@team/tool":"^1"}}"#,
        );
        let lock = json!({"lockfileVersion":3, "packages":{"node_modules/@team/tool":{"version":version}}});
        write(
            dir.path(),
            &format!("{name}/package-lock.json"),
            &lock.to_string(),
        );
    }
    write(
        dir.path(),
        "isolated/package.json",
        r#"{"dependencies":{"standalone":"^2"}}"#,
    );
    write(dir.path(), ".gitignore", "ignored/\n");
    write(dir.path(), ".narsilignore", "generated/\n");
    for folder in ["vendor", "node_modules", "ignored", "generated"] {
        write(
            dir.path(),
            &format!("{folder}/package.json"),
            r#"{"dependencies":{"skip":"*"} }"#,
        );
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path().join("ignored"), dir.path().join("alias")).unwrap();
    let report = inventory(&dir, SbomFormat::Json);
    let components = report["components"].as_array().unwrap();
    assert_eq!(components.len(), 3, "{report}");
    let shared = components
        .iter()
        .find(|c| c["purl"] == "pkg:npm/%40team/tool@1.0.0")
        .unwrap();
    assert_eq!(
        shared["manifests"],
        json!(["a/package-lock.json", "b/package-lock.json"])
    );
    assert!(components
        .iter()
        .any(|c| c["name"] == "standalone" && c["version"] == "^2"));
    for format in [SbomFormat::CycloneDX, SbomFormat::Spdx] {
        let report = inventory(&dir, format);
        let key = if format == SbomFormat::Spdx {
            "packages"
        } else {
            "components"
        };
        let packages = report[key].as_array().unwrap();
        let shared = packages
            .iter()
            .find(|p| {
                p["name"] == "@team/tool"
                    && (p["version"] == "1.0.0" || p["versionInfo"] == "1.0.0")
            })
            .unwrap();
        assert!(
            shared.to_string().contains("a/package-lock.json")
                && shared.to_string().contains("b/package-lock.json")
        );
    }
}

#[test]
fn additional_manifests_use_structured_fields() {
    let dir = TempDir::new().unwrap();
    for (path, contents) in [
        ("jvm/pom.xml", r#"<project xmlns="http://maven.apache.org/POM/4.0.0"><properties><lib.version>1.2</lib.version></properties><dependencyManagement><dependencies><dependency><groupId>unwanted</groupId><artifactId>unused</artifactId></dependency></dependencies></dependencyManagement><dependencies><dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>${lib.version}</version></dependency></dependencies></project>"#),
        ("dotnet/app.csproj", r#"<Project><ItemGroup><PackageReference Include="Lib.Example" Version="3.1"/><PackageReference Include="Nested"><Version>2.0</Version></PackageReference><PackageReference Update="Unused" Version="1"/></ItemGroup></Project>"#),
        ("php/composer.json", r#"{"require":{"php":">=8","ext-json":"*","example/pkg":"^2"}}"#),
        ("php/composer.lock", r#"{"packages":[{"name":"example/pkg","version":"2.1.2"}],"packages-dev":[]}"#),
        ("ruby/Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.1.0)\n      helper (~> 2.0)\n\nPLATFORMS\n  ruby\n"),
        ("py/pyproject.toml", "[project]\ndependencies=['sample[extra]>=1; python_version > \"3.8\"']\n[project.optional-dependencies]\nweb=['optional==2']"),
    ] { write(dir.path(), path, contents); }
    let report = inventory(&dir, SbomFormat::Json);
    let packages = report["components"].as_array().unwrap();
    for (name, version) in [
        ("org.example:lib", "1.2"),
        ("Lib.Example", "3.1"),
        ("Nested", "2.0"),
        ("example/pkg", "2.1.2"),
        ("rack", "3.1.0"),
        ("sample", ">=1"),
        ("optional", "==2"),
    ] {
        assert!(
            packages
                .iter()
                .any(|p| p["name"] == name && p["version"] == version),
            "{name} {report}"
        );
    }
    assert_eq!(packages.len(), 7, "{report}");
}

#[test]
fn malformed_locks_fall_back_and_disclose_gaps_in_each_format() {
    let dir = TempDir::new().unwrap();
    write(dir.path(), "web/package-lock.json", "{");
    write(
        dir.path(),
        "web/package.json",
        r#"{"dependencies":{"fallback":"^1"}}"#,
    );
    write(dir.path(), "another/pnpm-lock.yaml", "lockfileVersion: 5.4");
    for format in [SbomFormat::Json, SbomFormat::CycloneDX, SbomFormat::Spdx] {
        let report = inventory(&dir, format).to_string();
        for expected in [
            "fallback",
            "web/package-lock.json",
            "another/pnpm-lock.yaml",
        ] {
            assert!(report.contains(expected), "{report}");
        }
    }
}

#[test]
fn pnpm_v9_includes_scoped_and_transitive_packages_and_honors_importers() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "pnpm-lock.yaml",
        r#"lockfileVersion: '9.0'
importers:
  .: {}
  apps/a:
    dependencies:
      '@scope/direct':
        specifier: ^1
        version: 1.0.2
packages:
  '@scope/direct@1.0.2':
    resolution: {integrity: example}
  helper@2.2.0:
    resolution: {integrity: sample}
snapshots:
  '@scope/direct@1.0.2':
    dependencies: {helper: 2.2.0}
  helper@2.2.0: {}
"#,
    );
    for path in ["apps/a/package.json", "apps/independent/package.json"] {
        write(
            dir.path(),
            path,
            r#"{"dependencies":{"@scope/direct":"^1"}}"#,
        );
    }
    write(
        dir.path(),
        "apps/a/private/package-lock.json",
        r#"{"lockfileVersion":2,"packages":{"node_modules/helper":{"version":"3.0.0"}}}"#,
    );
    let report = inventory(&dir, SbomFormat::Json);
    let packages = report["components"].as_array().unwrap();
    assert!(packages
        .iter()
        .any(|p| p["purl"] == "pkg:npm/%40scope/direct@1.0.2"));
    assert!(packages.iter().any(|p| p["purl"] == "pkg:npm/helper@2.2.0"));
    assert!(packages.iter().any(|p| p["purl"] == "pkg:npm/helper@3.0.0"));
    let declaration = packages.iter().find(|p| p["locked"] == false).unwrap();
    assert_eq!(
        declaration["manifests"],
        json!(["apps/independent/package.json"])
    );
}

#[test]
fn package_read_limits_report_skipped_manifests() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "web/package.json",
        r#"{"dependencies":{"lodash":"^2"}}"#,
    );
    let limits = crate::ignore::IndexLimits {
        max_file_size: 1,
        ..Default::default()
    };
    let output = SupplyChainAnalyzer::new()
        .generate_sbom_with_limits(dir.path(), "root", "1", SbomFormat::Json, true, limits)
        .unwrap();
    let report: Value = serde_json::from_str(&output).unwrap();
    assert!(report["components"].as_array().unwrap().is_empty());
    assert!(report["coverage"]["gaps"]
        .to_string()
        .contains("web/package.json"));
}

#[test]
fn invalid_xml_does_not_resolve_entities_and_parse_errors_do_not_quote_secrets() {
    let dir = TempDir::new().unwrap();
    let secret = "private-example-for-redaction";
    write(
        dir.path(),
        "pom.xml",
        &format!(
            r#"<!DOCTYPE project [<!ENTITY example "{secret}">]><project><dependencies></dependencies></project>"#
        ),
    );
    write(
        dir.path(),
        "pyproject.toml",
        &format!("broken \"{secret}\""),
    );
    write(
        dir.path(),
        "package.json",
        &format!(
            r#"{{"dependencies":{{"demo":"git+https://user:{secret}@example.invalid/repo.git"}}}}"#
        ),
    );
    for format in [SbomFormat::Json, SbomFormat::CycloneDX, SbomFormat::Spdx] {
        let output = inventory(&dir, format).to_string();
        assert!(
            output.contains("pom.xml")
                && output.contains("pyproject.toml")
                && !output.contains(secret),
            "{output}"
        );
    }
}

#[test]
fn locks_without_registry_versions_keep_usable_evidence_and_declaration_fallbacks() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "web/package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"node_modules/good":{"version":"2.0.0"},"node_modules/bad":{}}}"#,
    );
    write(
        dir.path(),
        "web/package.json",
        r#"{"dependencies":{"fallback":"^1"}}"#,
    );
    write(dir.path(), "py/uv.lock", "version = 1\n[[package]]\nname = 'virtual'\nsource = { virtual = '.' }\n[[package]]\nname = 'sample'\nversion = '3.1'\n");
    write(
        dir.path(),
        "net/packages.lock.json",
        r#"{"version":1,"dependencies":{"net8.0":{"Resolved":{"type":"Direct","resolved":"1.0.2"}}}}"#,
    );
    for project in ["one", "two"] {
        write(
            dir.path(),
            &format!("net/{project}.csproj"),
            &format!(
                r#"<Project><ItemGroup><PackageReference Include="{project}" Version="1.*"/></ItemGroup></Project>"#
            ),
        );
    }
    let report = inventory(&dir, SbomFormat::Json);
    let packages = report["components"].as_array().unwrap();
    for name in ["good", "fallback", "sample", "Resolved", "one", "two"] {
        assert!(
            packages.iter().any(|p| p["name"] == name),
            "{name} {report}"
        );
    }
    assert!(!packages.iter().any(|p| p["name"] == "bad"));
    assert!(report["coverage"]["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g.as_str().unwrap().starts_with("web/package-lock.json")));
}

#[test]
fn python_requirements_keep_named_direct_refs_and_environment_groups() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "requirements.txt",
        "sample>=1 ; os_name == 'Linux'\ndirect @ https://private-key@example.invalid/file\n",
    );
    let report = inventory(&dir, SbomFormat::Json);
    assert!(report["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "sample" && p["version"] == ">=1"));
    assert!(report["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "direct"));
    assert!(!report.to_string().contains("private-key"));
}

#[test]
fn export_uses_schema_identifiers_and_resolvable_document_relationships() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"node_modules/pkg":{"version":"1.2.3","license":"MIT OR Apache-2.0"}}}"#,
    );
    let cdx: Value = serde_json::from_str(
        &SupplyChainAnalyzer::new()
            .generate_sbom(dir.path(), "root", "", SbomFormat::CycloneDX, true)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(cdx["bomFormat"], "CycloneDX");
    assert_eq!(cdx["specVersion"], "1.5");
    assert!(cdx["metadata"]["component"].get("version").is_none());
    assert_eq!(
        cdx["components"][0]["licenses"][0]["expression"],
        "MIT OR Apache-2.0"
    );
    let spdx = inventory(&dir, SbomFormat::Spdx);
    let p = &spdx["packages"][0];
    assert_eq!(p["externalRefs"][0]["referenceCategory"], "PACKAGE-MANAGER");
    assert_eq!(p["licenseDeclared"], "MIT OR Apache-2.0");
    assert_eq!(spdx["relationships"][0]["relatedSpdxElement"], p["SPDXID"]);
}

#[test]
fn pnpm_partial_lock_keeps_declarations_and_reports_missing_snapshot_metadata() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"dependencies":{"listed":"^1"}}"#,
    );
    write(
        dir.path(),
        "pnpm-lock.yaml",
        r#"lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      listed: {specifier: ^1, version: 1.0.0}
packages:
  listed@1.0.0: {resolution: {integrity: example}}
snapshots:
  listed@1.0.0: {dependencies: {missing: 1.2.3}}
  missing@1.2.3: {}
"#,
    );
    let report = inventory(&dir, SbomFormat::Json);
    let components = report["components"].as_array().unwrap();
    assert!(components
        .iter()
        .any(|c| c["name"] == "listed" && c["locked"] == true));
    assert!(components
        .iter()
        .any(|c| c["name"] == "listed" && c["locked"] == false));
    assert!(report["coverage"]["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g.as_str().unwrap().starts_with("pnpm-lock.yaml")));
}

#[test]
fn stale_npm_lock_retains_unlocked_declarations_and_normalizes_aliases() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"dependencies":{"secure":"npm:tweetnacl@^1","curves":"npm:@noble/curves","regular":"^2"}}"#,
    );
    write(
        dir.path(),
        "package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/other":{"version":"2.0.1"}}}"#,
    );
    let report = inventory(&dir, SbomFormat::Json);
    let packages = report["components"].as_array().unwrap();
    for (name, req) in [
        ("tweetnacl", "^1"),
        ("@noble/curves", "*"),
        ("regular", "^2"),
    ] {
        assert!(packages
            .iter()
            .any(|p| p["name"] == name && p["version"] == req && p["locked"] == false));
    }
    assert!(report["coverage"]["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g
            .as_str()
            .unwrap()
            .contains("package.json: declarations absent")));
}

#[test]
fn malformed_member_lock_never_inherits_parent_workspace_evidence() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"apps/web":{"dependencies":{"tweetnacl":"^1"}},"node_modules/web":{"link":true,"resolved":"apps/web"},"node_modules/tweetnacl":{"version":"1.0.3"}}}"#,
    );
    write(dir.path(), "apps/web/package-lock.json", "{");
    write(
        dir.path(),
        "apps/web/package.json",
        r#"{"dependencies":{"tweetnacl":"^1"}}"#,
    );
    let report = inventory(&dir, SbomFormat::Json);
    assert!(report["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p["name"] == "tweetnacl"
            && p["locked"] == false
            && p["manifests"] == json!(["apps/web/package.json"])));
}

#[test]
fn mixed_python_requirements_preserve_good_entries_and_omit_rejected_text() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "requirements.txt",
        "valid==2\n./sensitive-missing-path\nanother>=3\n",
    );
    write(
        dir.path(),
        "pyproject.toml",
        "[project]\ndependencies = ['third==4', './sensitive-missing-path']\n",
    );
    let report = inventory(&dir, SbomFormat::Json);
    for name in ["valid", "another", "third"] {
        assert!(report["components"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == name));
    }
    let gaps = report["coverage"]["gaps"].as_array().unwrap();
    for path in ["requirements.txt", "pyproject.toml"] {
        assert!(gaps.iter().any(|g| g
            .as_str()
            .unwrap()
            .starts_with(&format!("{path}: unsupported Python"))));
    }
    assert!(!report.to_string().contains("sensitive-missing-path"));
}

#[test]
fn yarn_bun_pnpm_v6_and_empty_package_json_work_accurately() {
    let dir = TempDir::new().unwrap();
    // Yarn Classic v1
    write(
        dir.path(),
        "yarn-v1/package.json",
        r#"{"dependencies":{"@scope/lib":"^1.0.0","lodash":"^4.17.21"}}"#,
    );
    write(
        dir.path(),
        "yarn-v1/yarn.lock",
        "# yarn lockfile v1\n\n\"@scope/lib@^1.0.0\":\n  version \"1.2.3\"\n  integrity sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\n\nlodash@^4.17.21:\n  version \"4.17.21\"\n",
    );
    // Yarn Berry v2+
    write(
        dir.path(),
        "yarn-berry/package.json",
        r#"{"dependencies":{"tweetnacl":"^1.0.3"}}"#,
    );
    write(
        dir.path(),
        "yarn-berry/yarn.lock",
        "__metadata:\n  version: 8\n\"tweetnacl@npm:^1.0.3\":\n  version: 1.0.3\n  resolution: \"tweetnacl@npm:1.0.3\"\n\"local-app@workspace:.\":\n  version: 0.0.0-use.local\n  resolution: \"local-app@workspace:.\"\n",
    );
    // Bun text lockfile (JSONC with trailing commas and comments)
    write(
        dir.path(),
        "bun-app/package.json",
        r#"{"dependencies":{"jose":"^5.9.0"}}"#,
    );
    write(
        dir.path(),
        "bun-app/bun.lock",
        "{\n  // Bun lockfile\n  \"lockfileVersion\": 1,\n  \"packages\": {\n    \"jose\": [\"jose@5.9.6\", \"\", {}, \"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==\",],\n  },\n}\n",
    );
    // pnpm v6 lockfile
    write(
        dir.path(),
        "pnpm-v6/package.json",
        r#"{"dependencies":{"@noble/curves":"^1.4.0"}}"#,
    );
    write(
        dir.path(),
        "pnpm-v6/pnpm-lock.yaml",
        "lockfileVersion: '6.0'\ndependencies:\n  '@noble/curves':\n    specifier: ^1.4.0\n    version: 1.4.2\npackages:\n  /@noble/curves@1.4.2:\n    resolution: {integrity: sha512-example}\n",
    );
    // Dependency-free package.json (like narsil-mcp/npm/package.json) must not emit a coverage gap
    write(
        dir.path(),
        "wrapper/package.json",
        r#"{"name":"cli-wrapper","version":"1.0.0"}"#,
    );

    let report = inventory(&dir, SbomFormat::Json);
    let components = report["components"].as_array().unwrap();
    for purl in [
        "pkg:npm/%40scope/lib@1.2.3",
        "pkg:npm/lodash@4.17.21",
        "pkg:npm/tweetnacl@1.0.3",
        "pkg:npm/jose@5.9.6",
        "pkg:npm/%40noble/curves@1.4.2",
    ] {
        assert!(
            components
                .iter()
                .any(|c| c["purl"] == purl && c["locked"] == true),
            "missing locked {purl} in {report}"
        );
    }
    // Check SHA-512 hash mapping in both CycloneDX and SPDX
    let spdx = inventory(&dir, SbomFormat::Spdx);
    let jose = spdx["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "jose")
        .unwrap();
    assert_eq!(jose["checksums"][0]["algorithm"], "SHA512");
    assert_eq!(
        jose["checksums"][0]["checksumValue"]
            .as_str()
            .unwrap()
            .len(),
        128
    );
    // wrapper/package.json has zero deps and should NOT appear as a coverage gap
    let gaps = report["coverage"]["gaps"].as_array().unwrap();
    assert!(
        !gaps
            .iter()
            .any(|g| g.as_str().unwrap().contains("wrapper/package.json")),
        "unexpected gap for empty package.json: {gaps:?}"
    );
}

#[test]
fn polyglot_ecosystems_swift_dart_elixir_gradle_pipenv_poetry_cocoapods_cpp() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "ios/Package.resolved",
        r#"{"version":2,"pins":[{"identity":"swift-crypto","location":"https://github.com/apple/swift-crypto.git","state":{"version":"3.10.0"}}]}"#,
    );
    write(
        dir.path(),
        "ios/Podfile.lock",
        "PODS:\n  - CryptoSwift (1.8.3)\n  - Firebase/Core (10.29.0):\n    - Firebase/CoreOnly\n",
    );
    write(
        dir.path(),
        "flutter/pubspec.lock",
        "packages:\n  cryptography:\n    source: hosted\n    version: \"2.7.0\"\n  flutter:\n    source: sdk\n    version: \"0.0.0\"\n",
    );
    write(
        dir.path(),
        "elixir/mix.lock",
        "%{\n  \"jose\": {:hex, :jose, \"1.11.10\", \"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\", [:mix], [], \"hexpm\"},\n}\n",
    );
    write(
        dir.path(),
        "jvm-lock/gradle.lockfile",
        "# This is a Gradle generated file for dependency locking.\norg.bouncycastle:bcprov-jdk18on:1.79=compileClasspath,runtimeClasspath\nempty=testCompileClasspath\n",
    );
    write(
        dir.path(),
        "jvm-cat/gradle/libs.versions.toml",
        "[versions]\ntink = \"1.15.0\"\n[libraries]\ntink = { module = \"com.google.crypto.tink:tink\", version.ref = \"tink\" }\n",
    );
    write(
        dir.path(),
        "jvm-script/build.gradle.kts",
        "dependencies {\n  implementation(\"com.nimbusds:nimbus-jose-jwt:9.47\")\n}\n",
    );
    write(
        dir.path(),
        "py-pipenv/Pipfile.lock",
        r#"{"_meta":{},"default":{"cryptography":{"version":"==44.0.0","hashes":["sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]}}}"#,
    );
    write(
        dir.path(),
        "py-poetry/pyproject.toml",
        "[tool.poetry.dependencies]\npython = \"^3.11\"\npyjwt = \"^2.9.0\"\n[dependency-groups]\ndev = [\"pytest>=8.0\"]\n",
    );
    write(
        dir.path(),
        "ruby-only/Gemfile",
        "source 'https://rubygems.org'\ngem 'rbnacl', '~> 7.1'\n",
    );
    write(
        dir.path(),
        "cpp-conan/conan.lock",
        r#"{"version":"0.5","requires":["openssl/3.4.0#abc123"]}"#,
    );
    write(
        dir.path(),
        "cpp-vcpkg/vcpkg.json",
        r#"{"dependencies":["libsodium",{"name":"mbedtls","version>=":"3.6.0"}]}"#,
    );

    let report = inventory(&dir, SbomFormat::Json);
    let components = report["components"].as_array().unwrap();
    for (purl, locked) in [
        ("pkg:swift/github.com/apple/swift-crypto@3.10.0", true),
        ("pkg:cocoapods/CryptoSwift@1.8.3", true),
        ("pkg:pub/cryptography@2.7.0", true),
        ("pkg:hex/jose@1.11.10", true),
        ("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.79", true),
        ("pkg:maven/com.google.crypto.tink/tink", false),
        ("pkg:maven/com.nimbusds/nimbus-jose-jwt", false),
        ("pkg:pypi/cryptography@44.0.0", true),
        ("pkg:pypi/pyjwt", false),
        ("pkg:pypi/pytest", false),
        ("pkg:gem/rbnacl", false),
        ("pkg:conan/openssl@3.4.0?rrev=abc123", true),
        ("pkg:generic/libsodium", false),
        ("pkg:generic/mbedtls", false),
    ] {
        assert!(
            components
                .iter()
                .any(|c| c["purl"] == purl && c["locked"] == locked),
            "missing {purl} (locked={locked}) in {report}"
        );
    }
    // Check pom.xml dependencyManagement fallback
    let pom_dir = TempDir::new().unwrap();
    write(
        pom_dir.path(),
        "pom.xml",
        r#"<project><version>2.0.0</version><dependencyManagement><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.79</version></dependency></dependencies></dependencyManagement><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId></dependency><dependency><groupId>com.example</groupId><artifactId>self-sub</artifactId><version>${project.version}</version></dependency></dependencies></project>"#,
    );
    let pom_report = inventory(&pom_dir, SbomFormat::Json);
    let pom_comps = pom_report["components"].as_array().unwrap();
    assert!(pom_comps
        .iter()
        .any(|c| c["name"] == "org.bouncycastle:bcprov-jdk18on" && c["version"] == "1.79"));
    assert!(pom_comps
        .iter()
        .any(|c| c["name"] == "com.example:self-sub" && c["version"] == "2.0.0"));
}

#[test]
fn swift_package_identity_excludes_credentials_and_accepts_scp_locations() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "Package.resolved",
        r#"{"version":2,"pins":[
      {"identity":"real", "location":"https://user:private-example@host.invalid/org/real.git?token=private-example#fragment", "state":{"version":"1.0.0"}},
      {"identity":"ssh", "location":"git@host.invalid:org/ssh.git", "state":{"version":"2.0.0"}}
    ]}"#,
    );
    for fmt in [SbomFormat::Json, SbomFormat::CycloneDX, SbomFormat::Spdx] {
        let report = inventory(&dir, fmt).to_string();
        assert!(!report.contains("private-example") && !report.contains("fragment"));
        assert!(report.contains("pkg:swift/host.invalid/org/real@1.0.0"));
        assert!(report.contains("pkg:swift/host.invalid/org/ssh@2.0.0"));
    }
}

#[test]
fn co_located_independent_resolvers_do_not_hide_other_manifests() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "bun.lock",
        r#"{"lockfileVersion":1,"packages":{"bun-only":["bun-only@1.2.3","",{}]}}"#,
    );
    write(
        dir.path(),
        "package-lock.json",
        r#"{"lockfileVersion":3,"packages":{"node_modules/npm-only":{"version":"3.2.1"}}}"#,
    );
    write(
        dir.path(),
        "Pipfile.lock",
        r#"{"default":{"pipenv-only":{"version":"==2.3"}}}"#,
    );
    write(
        dir.path(),
        "pyproject.toml",
        "[project]\ndependencies=['independent>=1']",
    );
    let report = inventory(&dir, SbomFormat::Json).to_string();
    for value in ["bun-only", "npm-only", "pipenv-only", "independent"] {
        assert!(report.contains(value), "{value}");
    }
}

#[test]
fn yarn_aliases_and_nested_dependency_named_version_preserve_canonical_coordinates() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "classic/yarn.lock",
        r#"# yarn lockfile v1
"secure@npm:tweetnacl@^1":
  version "1.0.3"
  dependencies:
    version "^2"
"#,
    );
    write(
        dir.path(),
        "berry/yarn.lock",
        r#"__metadata:
  version: 8
"curve@npm:@noble/curves@^1":
  version: 1.8.0
  resolution: "@noble/curves@npm:1.8.0"
"#,
    );
    let report = inventory(&dir, SbomFormat::Json);
    let components = report["components"].as_array().unwrap();
    for p in ["pkg:npm/tweetnacl@1.0.3", "pkg:npm/%40noble/curves@1.8.0"] {
        assert!(components.iter().any(|c| c["purl"] == p));
    }
}

#[test]
fn hashes_preserve_provenance_and_do_not_relabel_malformed_algorithm_markers() {
    assert!(parse_sbom_hash(&format!("sha256:{}", "a".repeat(128))).is_none());
    use base64::Engine as _;
    let sha256 = base64::engine::general_purpose::STANDARD.encode([1u8; 32]);
    let sha512 = base64::engine::general_purpose::STANDARD.encode([2u8; 64]);
    assert_eq!(
        decode_sri_hex(&format!("sha1-ignored sha256-{sha256} sha512-{sha512}")),
        Some("02".repeat(64))
    );
    let dir = TempDir::new().unwrap();
    for (dir_name, hash) in [
        ("a", sha256),
        (
            "b",
            base64::engine::general_purpose::STANDARD.encode([3u8; 32]),
        ),
    ] {
        let doc = json!({"lockfileVersion":3,"packages":{"node_modules/pkg":{"version":"1.0.0","integrity":format!("sha256-{hash}")}}});
        write(
            dir.path(),
            &format!("{dir_name}/package-lock.json"),
            &doc.to_string(),
        );
    }
    let report = inventory(&dir, SbomFormat::Json);
    for (prefix, hex) in [("a", "01"), ("b", "03")] {
        assert!(report["components"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |c| c["manifests"] == json!([format!("{prefix}/package-lock.json")])
                    && c["hashes"][0]["content"] == hex.repeat(32)
            ));
    }
}

#[cfg(unix)]
#[test]
fn sbom_registered_root_refuses_replaced_ancestor() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "projects/app/package.json",
        r#"{"dependencies":{"original":"^1"}}"#,
    );
    write(
        dir.path(),
        "outside/app/package.json",
        r#"{"dependencies":{"unrelated":"^2"}}"#,
    );
    let canonical = dir.path().join("projects/app").canonicalize().unwrap();
    std::fs::rename(dir.path().join("projects"), dir.path().join("previous")).unwrap();
    std::os::unix::fs::symlink(dir.path().join("outside"), dir.path().join("projects")).unwrap();
    assert!(SupplyChainAnalyzer::new()
        .generate_sbom_for_registered_root(
            &canonical,
            "app",
            "1",
            SbomFormat::Json,
            true,
            Default::default()
        )
        .is_err());
}

#[test]
fn actual_hex_tuple_uses_archive_hash_and_reports_other_package_sources() {
    let dir = TempDir::new().unwrap();
    let data = format!(
        r#"%{{
      # "unused": {{:hex, :example, "0.0", "{}", [:mix], [], "hexpm"}},
      "crypto": {{:hex, :jose, "1.12", "{}", [:mix], [], "hexpm", "{}"}},
      "fork": {{:git, "private-source", "revision", []}}
    }}"#,
        "1".repeat(64),
        "2".repeat(64),
        "3".repeat(64)
    );
    write(dir.path(), "mix.lock", &data);
    let report = inventory(&dir, SbomFormat::Json);
    let packages = report["components"].as_array().unwrap();
    assert_eq!(packages.len(), 1);
    assert_eq!(packages[0]["hashes"][0]["content"], "3".repeat(64));
    assert!(report["coverage"]["gaps"]
        .as_array()
        .unwrap()
        .iter()
        .any(|g| g.as_str().unwrap().contains("mix.lock")));
    assert!(!report.to_string().contains("private-source"));
}

#[test]
fn pnpm_v6_peer_metadata_proves_resolved_importers_and_preserves_integrity() {
    let dir = TempDir::new().unwrap();
    use base64::Engine as _;
    let digest = base64::engine::general_purpose::STANDARD.encode([2u8; 64]);
    write(dir.path(),"pnpm-lock.yaml",&format!("lockfileVersion: '6.0'\nimporters:\n  app:\n    dependencies:\n      tweetnacl: {{specifier: ^1, version: 1.0.3(peer@2.0.0)}}\npackages:\n  /tweetnacl@1.0.3(peer@2.0.0):\n    resolution: {{integrity: sha512-{digest}}}\n"));
    write(
        dir.path(),
        "app/package.json",
        r#"{"dependencies":{"tweetnacl":"^1"}}"#,
    );
    let report = inventory(&dir, SbomFormat::Json);
    assert_eq!(report["components"].as_array().unwrap().len(), 1);
    assert_eq!(
        report["components"][0]["hashes"][0]["content"],
        "02".repeat(64)
    );
    assert!(report["coverage"]["gaps"].as_array().unwrap().is_empty());
}

#[test]
fn static_build_readers_ignore_comments_and_example_strings() {
    let dir = TempDir::new().unwrap();
    write(dir.path(),"build.gradle.kts","/*\nimplementation(\"fake:example:1\")\n*/\ndependencies {\n  implementation(\"real:example:2\")\n}");
    write(
        dir.path(),
        "Package.swift",
        r#"// .package(url: "https://host.invalid/ghost.git", from: "1.0.0")
let packages = [.package(url: "https://host.invalid/real.git", from: "2.0.0")]
"#,
    );
    write(
        dir.path(),
        "Gemfile",
        "=begin\ngem 'ghost'\n=end\ngem 'real'\n",
    );
    let report = inventory(&dir, SbomFormat::Json);
    assert!(!report.to_string().contains("ghost") && !report.to_string().contains("fake"));
    assert_eq!(report["components"].as_array().unwrap().len(), 3);
}

#[test]
fn vcpkg_optional_features_are_inventory_inputs() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "vcpkg.json",
        r#"{"name":"app","version":"1","features":{"tls":{"description":"TLS","dependencies":[{"name":"openssl","version>=":"3.1"}]}}}"#,
    );
    let report = inventory(&dir, SbomFormat::Json);
    assert_eq!(report["components"][0]["name"], "openssl");
    assert_eq!(report["components"][0]["version"], ">=3.1");
}

#[test]
fn yarn_berry_and_bun_apply_coverage_to_declared_workspace_members() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "bun/bun.lock",
        r#"{"lockfileVersion":1,"workspaces":{"apps/web":{"dependencies":{"tweetnacl":"^1"}}},"packages":{"tweetnacl":["tweetnacl@1.0.3","",{}]}}"#,
    );
    write(
        dir.path(),
        "berry/yarn.lock",
        r#"__metadata:
  version: 8
"web@workspace:apps/web":
  resolution: "web@workspace:apps/web"
  dependencies:
    tweetnacl: "npm:^1"
"tweetnacl@npm:^1":
  version: 1.0.3
  resolution: "tweetnacl@npm:1.0.3"
"#,
    );
    for resolver in ["bun", "berry"] {
        for project in ["apps/web", "independent"] {
            write(
                dir.path(),
                &format!("{resolver}/{project}/package.json"),
                r#"{"dependencies":{"tweetnacl":"^1","unlocked":"^9"}}"#,
            );
        }
    }
    let report = inventory(&dir, SbomFormat::Json);
    let declared = report["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "tweetnacl" && p["locked"] == false)
        .unwrap();
    assert_eq!(
        declared["manifests"],
        json!([
            "berry/independent/package.json",
            "bun/independent/package.json"
        ])
    );
    let missing = report["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "unlocked")
        .unwrap();
    assert_eq!(missing["manifests"].as_array().unwrap().len(), 4);
}

#[test]
fn pipenv_incomplete_or_unselected_hashes_do_not_claim_a_resolved_artifact() {
    let dir = TempDir::new().unwrap();
    let doc = json!({"default":{"scoped":{"version":"==2.3","hashes":[format!("sha256:{}","a".repeat(64)),format!("sha256:{}","b".repeat(64))]},"unpinned":{"version":">=3"},"local":{"git":"https://example.test/source"}}});
    write(dir.path(), "Pipfile.lock", &doc.to_string());
    write(
        dir.path(),
        "Pipfile",
        "[packages]\nlocal = '*'\nunpinned = '>=3'\n",
    );
    let report = inventory(&dir, SbomFormat::Json);
    let packages = report["components"].as_array().unwrap();
    assert!(packages
        .iter()
        .any(|p| p["name"] == "scoped" && p["hashes"].as_array().unwrap().is_empty()));
    for name in ["unpinned", "local"] {
        assert!(packages
            .iter()
            .any(|p| p["name"] == name && p["locked"] == false));
    }
    assert!(!packages
        .iter()
        .any(|p| p["version"] == ">=3" && p["locked"] == true));
}

#[test]
fn discovery_reports_only_actual_package_limit_truncation() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"dependencies":{"one":"1","two":"2"}}"#,
    );
    let inventory = SupplyChainAnalyzer::new()
        .generate_sbom_with_limits(
            dir.path(),
            "root",
            "1",
            SbomFormat::Json,
            true,
            crate::ignore::IndexLimits {
                max_index_files: 2,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!inventory.contains("package occurrence limit"));
}

#[test]
fn scoped_conan_references_keep_separate_channels_and_recipe_revisions() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "conan.lock",
        r#"{"version":"0.5","requires":["openssl/3.1@vendor/stable#a1b2%165432.1","openssl/3.1@vendor/testing#c3d4%165433.1"]}"#,
    );
    let doc = inventory(&dir, SbomFormat::Json);
    for id in [
        "pkg:conan/openssl@3.1?channel=stable&rrev=a1b2&user=vendor",
        "pkg:conan/openssl@3.1?channel=testing&rrev=c3d4&user=vendor",
    ] {
        assert!(doc["components"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["purl"] == id));
    }
}

#[test]
fn source_only_yarn_and_pip_includes_disclose_unresolved_inputs() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "web/yarn.lock",
        r#"__metadata:
  version: 8
"tweetnacl@file:fork":
  version: 1.0.3
  resolution: "tweetnacl@file:fork"
"#,
    );
    write(dir.path(), "requirements.txt", "-r constraints/local.txt\n");
    let doc = inventory(&dir, SbomFormat::Json);
    assert!(doc["components"].as_array().unwrap().is_empty());
    for p in ["web/yarn.lock", "requirements.txt"] {
        assert!(doc["coverage"]["gaps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g.as_str().unwrap().starts_with(p)));
    }
}

#[test]
fn malformed_unicode_bun_tuple_does_not_hide_other_packages() {
    let dir = TempDir::new().unwrap();
    write(
        dir.path(),
        "bun.lock",
        r#"{"lockfileVersion":1,"packages":{"bad":["　a@1.0.0"],"good":["good@2.0.1","",{}]}}"#,
    );
    let report = inventory(&dir, SbomFormat::Json);
    assert_eq!(report["components"][0]["name"], "good");
    assert!(!report["coverage"]["gaps"].as_array().unwrap().is_empty());
}
