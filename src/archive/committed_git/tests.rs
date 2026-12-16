use super::validate;
use crate::archive::test_support::TestRoot;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::process::Command;

const APP_POLICY: &str = r#"{
    "label": "App",
    "reservedRoots": ["artifacts"],
    "reservedComponents": [".git"],
    "reservedBasenames": ["release.env", "sparkle_private_key"],
    "reservedSuffixes": [".p8", ".p12", ".pem", ".local.xcconfig"],
    "attributes": {
        "export-ignore": {"allowedValues": ["unset", "unspecified"]},
        "export-subst": {"allowedValues": ["unset", "unspecified"]},
        "filter": {"allowedValues": ["unset", "unspecified"]},
        "working-tree-encoding": {"allowedValues": ["unset", "unspecified"]},
        "ident": {"allowedValues": ["unset", "unspecified"]},
        "eol": {"allowedValues": ["unset", "unspecified", "lf"]}
    }
}"#;

const SDK_POLICY: &str = r#"{
    "label": "SDK",
    "attributes": {"export-ignore": {"deniedValues": ["set"]}},
    "pathPrefix": "packages/Fixture/"
}"#;

fn git(root: &Path, arguments: &[&str]) -> String {
    let output = Command::new("/usr/bin/git")
        .env_clear()
        .envs([
            ("GIT_ALLOW_PROTOCOL", ""),
            ("GIT_CONFIG_GLOBAL", "/dev/null"),
            ("GIT_CONFIG_NOSYSTEM", "1"),
            ("GIT_ATTR_NOSYSTEM", "1"),
            ("GIT_AUTHOR_NAME", "VM Runner"),
            ("GIT_AUTHOR_EMAIL", "runner@example.invalid"),
            ("GIT_COMMITTER_NAME", "VM Runner"),
            ("GIT_COMMITTER_EMAIL", "runner@example.invalid"),
        ])
        .args([
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "core.ignoreCase=false",
            "-c",
            "core.precomposeUnicode=false",
        ])
        .current_dir(root)
        .args(arguments)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim_end().into()
}

fn repository() -> TestRoot {
    let root = TestRoot::new();
    git(&root.0, &["init", "--quiet", "--template="]);
    root
}

fn commit(root: &Path) -> String {
    git(root, &["commit", "-qm", "fixture"]);
    git(root, &["rev-parse", "HEAD"])
}

fn assert_rejected(root: &Path, revision: &str, policy: &str, diagnostic: &str) {
    let error = validate(root, revision, policy.as_bytes()).unwrap_err();
    assert!(error.to_string().contains(diagnostic), "{error}");
}

#[test]
fn app_admission_uses_only_the_requested_commit_and_its_attributes() {
    let root = repository();
    let root = &root.0;
    fs::write(root.join(".gitattributes"), "* text=auto eol=lf\n").unwrap();
    fs::write(root.join("empty"), b"").unwrap();
    fs::create_dir(root.join("scripts")).unwrap();
    fs::write(root.join("scripts/run.sh"), "#!/bin/sh\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["update-index", "--chmod=+x", "scripts/run.sh"]);
    let revision = commit(root);

    fs::write(root.join(".gitattributes"), "* export-ignore\n").unwrap();
    fs::write(root.join("head-only"), "different revision\n").unwrap();
    git(root, &["add", ".gitattributes", "head-only"]);
    let head = commit(root);
    assert_rejected(root, &head, APP_POLICY, "export-ignored App path");

    fs::write(root.join(".gitattributes"), "* filter=fixture\n").unwrap();
    git(root, &["add", ".gitattributes"]);
    fs::write(root.join(".gitattributes"), "* ident\n").unwrap();
    fs::remove_file(root.join("empty")).unwrap();
    fs::create_dir_all(root.join(".git/info")).unwrap();
    fs::write(
        root.join(".git/info/attributes"),
        "* working-tree-encoding=UTF-16\n",
    )
    .unwrap();
    fs::write(root.join(".git/fixture-attributes"), "* export-subst\n").unwrap();
    git(
        root,
        &[
            "config",
            "--local",
            "core.attributesFile",
            ".git/fixture-attributes",
        ],
    );

    assert_eq!(
        validate(root, &revision, APP_POLICY.as_bytes()).unwrap(),
        BTreeMap::from([
            (".gitattributes".to_owned(), false),
            ("empty".to_owned(), false),
            ("scripts".to_owned(), true),
            ("scripts/run.sh".to_owned(), false),
        ])
    );
}

#[test]
fn sdk_admission_rejects_export_ignored_directories_with_the_source_prefix() {
    let root = repository();
    let root = &root.0;
    fs::create_dir(root.join("hidden")).unwrap();
    fs::write(root.join("hidden/file"), b"").unwrap();
    fs::write(root.join(".gitattributes"), "hidden export-ignore\n").unwrap();
    git(root, &["add", "."]);
    assert_rejected(
        root,
        &commit(root),
        SDK_POLICY,
        "export-ignored SDK path: packages/Fixture/hidden",
    );
}

#[test]
fn app_admission_rejects_committed_source_rewrites() {
    let root = repository();
    let root = &root.0;
    fs::create_dir(root.join("source")).unwrap();
    fs::write(root.join("source/tracked"), "ordinary bytes\n").unwrap();
    git(root, &["add", "source/tracked"]);
    for (rule, expected) in [
        ("eol=crlf", "eol=crlf"),
        ("export-subst", "export-subst=set"),
        ("filter=lfs", "filter=lfs"),
        ("ident", "ident=set"),
        (
            "working-tree-encoding=UTF-16",
            "working-tree-encoding=UTF-16",
        ),
    ] {
        fs::write(
            root.join("source/.gitattributes"),
            format!("tracked {rule}\n"),
        )
        .unwrap();
        git(root, &["add", "source/.gitattributes"]);
        assert_rejected(
            root,
            &commit(root),
            APP_POLICY,
            &format!("source/tracked has {expected}"),
        );
    }
}

#[test]
fn app_admission_rejects_nested_private_basenames() {
    let root = repository();
    let root = &root.0;
    fs::create_dir(root.join("config")).unwrap();
    fs::write(root.join("config/SPARKLE_PRIVATE_KEY"), b"fixture").unwrap();
    git(root, &["add", "."]);
    assert_rejected(
        root,
        &commit(root),
        APP_POLICY,
        "Unsafe captured App source path: config/SPARKLE_PRIVATE_KEY",
    );
}

#[test]
fn app_admission_rejects_symlinks_and_gitlinks() {
    let root = repository();
    let root = &root.0;
    fs::write(root.join("tracked"), b"fixture").unwrap();
    symlink("tracked", root.join("alias")).unwrap();
    git(root, &["add", "."]);
    let revision = commit(root);
    assert_rejected(
        root,
        &revision,
        APP_POLICY,
        "Unsafe captured App source path: alias",
    );

    git(root, &["rm", "alias"]);
    git(
        root,
        &[
            "update-index",
            "--add",
            "--cacheinfo",
            &format!("160000,{revision},submodule"),
        ],
    );
    assert_rejected(
        root,
        &commit(root),
        APP_POLICY,
        "Unsafe captured App source path: submodule",
    );
}

#[test]
fn admission_rejects_colliding_directory_names() {
    for paths in [
        ["caf\u{e9}/one", "cafe\u{301}/two"],
        ["\u{a7ce}/one", "\u{a7cf}/two"],
    ] {
        let root = repository();
        let root = &root.0;
        fs::write(root.join("tracked"), b"fixture").unwrap();
        let blob = git(root, &["hash-object", "-w", "tracked"]);
        for path in paths {
            git(
                root,
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("100644,{blob},{path}"),
                ],
            );
        }
        let revision = commit(root);
        assert_rejected(
            root,
            &revision,
            APP_POLICY,
            "Ambiguous captured App source path",
        );
        assert_rejected(
            root,
            &revision,
            SDK_POLICY,
            "Ambiguous captured SDK source path",
        );
    }
}
