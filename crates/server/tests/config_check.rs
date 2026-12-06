//! `oidc-exchange config check` is the pre-flight an operator runs before a
//! deployment. It must refuse a config the server would refuse to start with,
//! including one whose store or key manager was never set.

use std::path::Path;
use std::process::{Command, Output};

/// Run `config check` with an empty environment, so no `OIDC_EXCHANGE__…`
/// variable of the test host reaches it.
fn config_check(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_oidc-exchange"))
        .arg("config")
        .arg("check")
        .args(args)
        .env_clear()
        .output()
        .expect("the oidc-exchange binary runs")
}

fn write(dir: &Path, name: &str, contents: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("the fixture is written");
    path.to_string_lossy().into_owned()
}

fn assert_refused(output: &Output, expected: &[&str]) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "config check must fail, printed: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    for fragment in expected {
        assert!(
            stderr.contains(fragment),
            "expected {fragment:?} in: {stderr}"
        );
    }
}

const STORE: &str =
    "[repository]\nadapter = \"sqlite\"\n[repository.sqlite]\npath = \":memory:\"\n";
const KEYS: &str = "[key_manager]\nadapter = \"local\"\n[key_manager.local]\n\
                    private_key_path = \"key.pem\"\nalgorithm = \"EdDSA\"\nkid = \"k1\"\n";

/// The reported trigger: the operator's settings never reached the service.
/// Every form of the command refuses the config and names the missing key.
#[test]
fn a_config_with_no_store_fails_the_check_in_every_form() {
    let dir = tempfile::tempdir().expect("tempdir");
    let empty = dir.path().to_string_lossy().into_owned();
    let misspelt = write(
        dir.path(),
        "misspelt.toml",
        "[repositories]\nadapter = \"sqlite\"\n",
    );
    let expected = [
        "repository.adapter is not set",
        "OIDC_EXCHANGE__REPOSITORY__ADAPTER",
    ];

    assert_refused(&config_check(&["--dir", &empty]), &expected);
    assert_refused(&config_check(&["--file", &misspelt]), &expected);
    assert_refused(&config_check(&[&misspelt]), &expected);
}

#[test]
fn a_signing_role_with_no_key_manager_fails_the_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(dir.path(), "deployment.toml", STORE);

    assert_refused(
        &config_check(&[&path]),
        &[
            "key_manager.adapter is not set",
            "OIDC_EXCHANGE__KEY_MANAGER__ADAPTER",
        ],
    );
}

#[test]
fn a_config_that_selects_what_its_role_needs_passes_the_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    let exchange = write(dir.path(), "exchange.toml", &format!("{STORE}{KEYS}"));
    let admin = write(
        dir.path(),
        "admin.toml",
        &format!("[server]\nrole = \"admin\"\n{STORE}"),
    );

    for path in [&exchange, &admin] {
        let output = config_check(&["--file", path]);
        assert!(
            output.status.success(),
            "config check must pass for {path}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
