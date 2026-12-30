//! Optional redaction of secrets in captured command-line arguments.

use crate::{engine::Alert, event::EventBody};

/// Replacement written in place of a secret value.
pub const REDACTED: &str = "[REDACTED]";

/// Long options whose value is a secret, without the leading dashes.
const SECRET_FLAGS: [&str; 8] = [
    "password", "passwd", "pass", "token", "secret", "api-key", "api_key", "apikey",
];

/// Words that mark a `KEY=value` pair as secret when they end the key.
const SECRET_KEYS: [&str; 7] = [
    "password", "passwd", "token", "secret", "api_key", "api-key", "apikey",
];

fn is_secret_flag(name: &str) -> bool {
    SECRET_FLAGS.iter().any(|f| name.eq_ignore_ascii_case(f))
}

/// `PGPASSWORD`, `AWS_SECRET_ACCESS_KEY` is not matched by suffix, so keys are
/// also matched when a secret word is a whole `_`/`-` separated part.
fn is_secret_key(key: &str) -> bool {
    if key.is_empty() || key.starts_with('-') {
        return false;
    }
    let k = key.to_ascii_lowercase();
    if SECRET_KEYS.contains(&k.as_str()) {
        return true;
    }
    k.split(['_', '-'])
        .any(|part| matches!(part, "password" | "passwd" | "token" | "secret" | "apikey"))
        || k.contains("api_key")
        || k.contains("api-key")
}

/// Replaces secret values in `args` with `[REDACTED]`, in place.
pub fn redact_args(args: &mut [String]) {
    let mut hide_next = false;
    for arg in args.iter_mut() {
        if hide_next {
            hide_next = false;
            // A following option is not a value.
            if !arg.starts_with('-') || arg == "-" {
                *arg = REDACTED.to_owned();
                continue;
            }
        }
        if let Some(rest) = arg.strip_prefix("--") {
            match rest.split_once('=') {
                Some((name, _)) if is_secret_flag(name) => {
                    *arg = format!("--{name}={REDACTED}");
                }
                Some(_) => {}
                None if is_secret_flag(rest) => hide_next = true,
                None => {}
            }
            continue;
        }
        if let Some((key, _)) = arg.split_once('=')
            && is_secret_key(key)
        {
            *arg = format!("{key}={REDACTED}");
        }
    }
}

/// Redacts the arguments of an exec event. Other events are unchanged.
pub fn redact_body(body: &mut EventBody) {
    if let EventBody::Exec { args, .. } = body {
        redact_args(args);
    }
}

pub fn redact_alert(alert: &mut Alert) {
    redact_body(&mut alert.event.body);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(args: &[&str]) -> Vec<String> {
        let mut v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        redact_args(&mut v);
        v
    }

    #[test]
    fn redacts_flag_equals_value() {
        assert_eq!(
            r(&["mysql", "--password=hunter2", "--token=abc"]),
            ["mysql", "--password=[REDACTED]", "--token=[REDACTED]"]
        );
        assert_eq!(
            r(&["app", "--secret=s", "--api-key=k", "--api_key=k2"]),
            [
                "app",
                "--secret=[REDACTED]",
                "--api-key=[REDACTED]",
                "--api_key=[REDACTED]"
            ]
        );
    }

    #[test]
    fn redacts_separate_value() {
        assert_eq!(
            r(&["curl", "--token", "abc", "--password", "hunter2", "-v"]),
            [
                "curl",
                "--token",
                "[REDACTED]",
                "--password",
                "[REDACTED]",
                "-v"
            ]
        );
        assert_eq!(r(&["x", "--secret", "s"]), ["x", "--secret", "[REDACTED]"]);
        assert_eq!(
            r(&["x", "--api-key", "k"]),
            ["x", "--api-key", "[REDACTED]"]
        );
    }

    #[test]
    fn redacts_key_value_pairs() {
        assert_eq!(
            r(&[
                "env",
                "DB_PASSWORD=pw",
                "GITHUB_TOKEN=t",
                "API_KEY=k",
                "MODE=prod"
            ]),
            [
                "env",
                "DB_PASSWORD=[REDACTED]",
                "GITHUB_TOKEN=[REDACTED]",
                "API_KEY=[REDACTED]",
                "MODE=prod"
            ]
        );
    }

    #[test]
    fn leaves_ordinary_arguments_alone() {
        let args = ["ls", "-la", "--color=auto", "--tokens", "password", "a=b"];
        assert_eq!(r(&args), args);
        // A trailing secret flag has no value to hide.
        assert_eq!(r(&["x", "--password"]), ["x", "--password"]);
        // The next option is not mistaken for a value.
        assert_eq!(
            r(&["x", "--password", "--verbose"]),
            ["x", "--password", "--verbose"]
        );
    }

    #[test]
    fn flag_names_are_case_insensitive() {
        assert_eq!(r(&["x", "--Password=abc"]), ["x", "--Password=[REDACTED]"]);
    }
}
