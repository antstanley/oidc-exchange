//! `oidc-exchange config check` is the pre-flight an operator runs before a
//! deployment. It must refuse a config the server would refuse to start with,
//! including one whose store or key manager was never set, and it must say
//! when settings the operator wrote have no effect.

use std::path::Path;
use std::process::{Command, Output};

/// Run the binary with `args`, an environment holding only `envs`, and
/// `cwd` as its working directory when given, so no `OIDC_EXCHANGE__…`
/// variable of the test host reaches it.
fn run(args: &[&str], envs: &[(&str, &str)], cwd: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oidc-exchange"));
    command.args(args).env_clear().envs(envs.iter().copied());
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    command.output().expect("the oidc-exchange binary runs")
}

/// Run `config check` with an empty environment.
fn config_check(args: &[&str]) -> Output {
    config_check_with_env(args, &[])
}

fn config_check_with_env(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut full = vec!["config", "check"];
    full.extend_from_slice(args);
    run(&full, envs, None)
}

fn write(dir: &Path, name: &str, contents: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("the fixture is written");
    path.to_string_lossy().into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// The lines `config check` prints as warnings.
fn warning_lines(output: &Output) -> Vec<String> {
    stderr(output)
        .lines()
        .filter(|line| line.starts_with("warning: "))
        .map(str::to_string)
        .collect()
}

fn assert_refused(output: &Output, expected: &[&str]) {
    let stderr = stderr(output);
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
    assert_display_form(&stderr);
}

/// The error is printed as its message, the way the docs show it, not as the
/// `Debug` form of the error value with its quotes escaped.
fn assert_display_form(stderr: &str) {
    assert!(
        !stderr.contains("ConfigError {") && !stderr.contains("\\\""),
        "the error must be printed in its Display form, got: {stderr}"
    );
}

fn assert_passed(output: &Output) {
    assert!(
        output.status.success(),
        "config check must pass: {}",
        stderr(output)
    );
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
        assert_passed(&output);
        assert!(
            warning_lines(&output).is_empty(),
            "a config with only known keys draws no warning: {}",
            stderr(&output)
        );
    }
}

/// The server itself, not only `config check`, prints a start-up error as its
/// message on stderr and exits non-zero.
#[test]
fn the_server_prints_a_start_up_error_as_its_message() {
    let dir = tempfile::tempdir().expect("tempdir");

    let output = run(&[], &[], Some(dir.path()));

    assert!(!output.status.success(), "the server must not start");
    let stderr = stderr(&output);
    assert!(
        stderr.contains("repository.adapter is not set") && stderr.contains("`adapter` under"),
        "expected the missing-store error in: {stderr}"
    );
    assert_display_form(&stderr);
}

/// An adapter chosen without the table that configures it. Each case is
/// refused by `config check`, and the server refuses it with the same
/// message, before it opens a store or makes a network call.
#[test]
fn an_adapter_without_its_section_fails_the_check_with_the_servers_message() {
    let cases: [(&str, String, &str); 7] = [
        (
            "dynamodb",
            format!("[repository]\nadapter = \"dynamodb\"\n{KEYS}"),
            "repository.adapter is 'dynamodb' but [repository.dynamodb] section is missing",
        ),
        (
            "postgres",
            format!("[repository]\nadapter = \"postgres\"\n{KEYS}"),
            "repository.adapter is 'postgres' but [repository.postgres] section is missing",
        ),
        (
            "valkey",
            format!("{STORE}{KEYS}[session_repository]\nadapter = \"valkey\"\n"),
            "session_repository.adapter is 'valkey' but [session_repository.valkey] section \
             is missing",
        ),
        (
            "session-postgres",
            format!("{STORE}{KEYS}[session_repository]\nadapter = \"postgres\"\n"),
            "session_repository.adapter is 'postgres' but [repository.postgres] section is \
             missing",
        ),
        (
            "kms",
            format!("{STORE}[key_manager]\nadapter = \"kms\"\n"),
            "key_manager.adapter is 'kms' but [key_manager.kms] section is missing",
        ),
        (
            "sqs",
            format!("{STORE}{KEYS}[audit]\nadapter = \"sqs\"\n"),
            "audit.adapter is 'sqs' but [audit.sqs] section is missing",
        ),
        (
            "webhook",
            format!(
                "[server]\nrole = \"admin\"\n{STORE}[user_sync]\nenabled = true\n\
                 adapter = \"webhook\"\n"
            ),
            "user_sync.adapter is 'webhook' but [user_sync.webhook] section is missing",
        ),
    ];

    for (name, contents, expected) in cases {
        let dir = tempfile::tempdir().expect("tempdir");
        let config_dir = dir.path().join("config");
        std::fs::create_dir(&config_dir).expect("config dir");
        let path = write(&config_dir, "default.toml", &contents);

        for form in [vec![path.as_str()], vec!["--file", path.as_str()]] {
            assert_refused(&config_check(&form), &[expected]);
        }

        let server = run(&[], &[], Some(dir.path()));
        assert!(
            !server.status.success(),
            "{name}: the server must not start"
        );
        let server_stderr = stderr(&server);
        assert!(
            server_stderr.contains(expected),
            "{name}: the server must print {expected:?}, printed: {server_stderr}"
        );
        assert_display_form(&server_stderr);
    }
}

/// `OIDC_EXCHANGE_ENV` naming an overlay that does not exist is not an error
/// (some deployments set it only as a label), but the check says, once, which
/// file it looked for.
#[test]
fn a_missing_overlay_is_reported_once_by_the_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "default.toml", &format!("{STORE}{KEYS}"));
    let config_dir = dir.path().to_string_lossy().into_owned();

    let output = config_check_with_env(
        &["--dir", &config_dir],
        &[("OIDC_EXCHANGE_ENV", "production")],
    );

    assert_passed(&output);
    let warnings = warning_lines(&output);
    assert_eq!(warnings.len(), 1, "one warning, got: {warnings:?}");
    let expected_path = dir.path().join("production.toml");
    assert!(
        warnings[0].contains("OIDC_EXCHANGE_ENV")
            && warnings[0].contains(&*expected_path.to_string_lossy()),
        "the warning names the variable and the file looked for: {}",
        warnings[0]
    );

    // An overlay that exists, even an empty one, draws no warning.
    write(dir.path(), "production.toml", "");
    let output = config_check_with_env(
        &["--dir", &config_dir],
        &[("OIDC_EXCHANGE_ENV", "production")],
    );
    assert_passed(&output);
    assert!(warning_lines(&output).is_empty(), "{}", stderr(&output));
}

/// A misspelt section or key is ignored rather than rejected, so the check
/// names each one with its full path and the source that set it, and never
/// its value. Keys the operator names (providers, claims), keys a provider
/// collects, and environment overrides of real keys draw no warning.
#[test]
fn unknown_keys_are_reported_with_their_path_and_source() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(
        dir.path(),
        "deployment.toml",
        &format!(
            "[repository]\nadapter = \"sqlite\"\nadaptor = \"canary-one\"\n\
             [repository.sqlite]\npath = \":memory:\"\npth = \"canary-two\"\n\
             {KEYS}\
             [repositories]\nadapter = \"canary-three\"\n\
             [token.custom_claims]\nmy_claim = \"value\"\n\
             [providers.my_idp]\nadapter = \"oidc\"\nissuer = \"https://idp.example.com\"\n\
             client_id = \"abc\"\nscopes = [\"openid\"]\n"
        ),
    );
    let envs = [
        ("OIDC_EXCHANGE__REPOSITORY_ADAPTER", "canary-four"),
        ("OIDC_EXCHANGE__SERVER__PORT", "9090"),
        (
            "OIDC_EXCHANGE__PROVIDERS__MY_IDP__CLIENT_SECRET",
            "canary-five",
        ),
    ];

    let output = config_check_with_env(&["--file", &path], &envs);

    assert_passed(&output);
    let warnings = warning_lines(&output);
    let from_file = format!("config file {path}");
    for key in [
        "repository.adaptor",
        "repository.sqlite.pth",
        "repositories",
    ] {
        assert!(
            warnings
                .iter()
                .any(|w| w.contains(&format!("{key} ")) && w.contains(&from_file)),
            "expected a warning naming {key} and {from_file}: {warnings:?}"
        );
    }
    assert!(
        warnings.iter().any(|w| w.contains("repository_adapter ")
            && w.contains("the OIDC_EXCHANGE__REPOSITORY_ADAPTER environment variable")),
        "expected a warning naming the misspelt override: {warnings:?}"
    );
    assert_eq!(warnings.len(), 4, "no other key is unknown: {warnings:?}");
    let all = stderr(&output);
    assert!(!all.contains("canary"), "a value was printed: {all}");

    // The bare form consults no environment, and names the file it read.
    let output = config_check(&[&path]);
    assert_passed(&output);
    let warnings = warning_lines(&output);
    assert_eq!(warnings.len(), 3, "{warnings:?}");
    assert!(
        warnings.iter().all(|w| w.contains(&from_file)),
        "{warnings:?}"
    );
}

/// Warnings are printed before the error, so a misspelt section is named next
/// to the error its missing setting causes.
#[test]
fn an_unknown_section_is_named_beside_the_error_it_causes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(
        dir.path(),
        "misspelt.toml",
        "[repositories]\nadapter = \"sqlite\"\n",
    );

    let output = config_check(&["--file", &path]);

    assert_refused(&output, &["repository.adapter is not set"]);
    let warnings = warning_lines(&output);
    assert!(
        warnings.len() == 1 && warnings[0].contains("repositories "),
        "{warnings:?}"
    );
}

/// Every form of the command, for one file: the bare path, `--file`, and
/// `--dir` on a directory holding the file as `default.toml`.
fn every_form(contents: &str, envs: &[(&str, &str)]) -> Vec<Output> {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(dir.path(), "default.toml", contents);
    let dir_path = dir.path().to_string_lossy().into_owned();
    vec![
        config_check_with_env(&[&path], envs),
        config_check_with_env(&["--file", &path], envs),
        config_check_with_env(&["--dir", &dir_path], envs),
    ]
}

/// The summary a passing check prints holds no connection string, no
/// provider secret and no copy of the warnings, which go to stderr.
#[test]
fn the_summary_shows_no_secret_and_no_warning() {
    let config = format!(
        "{KEYS}[repository]\nadapter = \"postgres\"\n\
         [repository.postgres]\nurl = \"postgres://app:CANARY-pg@db.example/app\"\n\
         [session_repository]\nadapter = \"valkey\"\n\
         [session_repository.valkey]\nurl = \"redis://:CANARY-valkey@cache.example:6379\"\n\
         [internal_api]\nshared_secret = \"CANARY-0123456789abcdef0123456789abcdef\"\n\
         [user_sync.webhook]\nurl = \"https://hooks.example.com/x\"\nsecret = \"CANARY-webhook\"\n\
         [providers.idp]\nadapter = \"oidc\"\nissuer = \"https://idp.example.com\"\n\
         client_id = \"shown-client-id\"\nclient_secret = \"CANARY-client\"\n\
         [server]\nhostname = \"CANARY-unknown\"\n"
    );
    for output in every_form(&config, &[]) {
        assert_passed(&output);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains("CANARY"), "{stdout}");
        assert!(!stdout.contains("load_warnings"), "{stdout}");
        assert!(stdout.contains("shown-client-id"), "{stdout}");
        assert!(!stderr(&output).contains("CANARY"), "{}", stderr(&output));
        assert_eq!(warning_lines(&output).len(), 1, "{}", stderr(&output));
    }
}

/// A file that is not valid TOML is refused with the place of the error and
/// without the line, which is where a secret missing its closing quote is.
#[test]
fn a_toml_syntax_error_is_reported_without_the_line() {
    let config = format!("{STORE}{KEYS}[internal_api]\nshared_secret = \"CANARY-secret\n");
    for output in every_form(&config, &[]) {
        assert_refused(&output, &["config TOML is invalid", " at line 12, column "]);
        assert!(!stderr(&output).contains("CANARY"), "{}", stderr(&output));
    }
}

/// A secret made only of digits can be set through an environment variable,
/// and is not printed.
#[test]
fn a_secret_of_digits_is_accepted_from_the_environment() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = write(dir.path(), "default.toml", &format!("{STORE}{KEYS}"));
    let dir_path = dir.path().to_string_lossy().into_owned();
    let envs = [(
        "OIDC_EXCHANGE__INTERNAL_API__SHARED_SECRET",
        "00123456789012345678901234567890",
    )];
    for args in [
        vec!["--file", path.as_str()],
        vec!["--dir", dir_path.as_str()],
    ] {
        let output = config_check_with_env(&args, &envs);
        assert_passed(&output);
        assert!(warning_lines(&output).is_empty(), "{}", stderr(&output));
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(!stdout.contains("0012345678"), "{stdout}");
    }
}

/// An `oidc` provider whose settings the server would refuse at start-up
/// fails the check with the same message, where the role builds providers.
#[test]
fn a_provider_the_server_would_refuse_fails_the_check() {
    let provider = "[providers.idp]\nadapter = \"oidc\"\nissuer = \"https://idp.example.com\"\n";
    let config = format!("{STORE}{KEYS}{provider}");
    for output in every_form(&config, &[]) {
        assert_refused(
            &output,
            &["Error: config error: provider 'idp': missing 'client_id'"],
        );
    }

    let admin = format!("[server]\nrole = \"admin\"\n{STORE}{provider}");
    for output in every_form(&admin, &[]) {
        assert_passed(&output);
    }
}
