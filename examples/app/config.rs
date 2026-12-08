//! Reads the app's settings from the environment.

use std::env;

pub enum StoreKind {
    Memory,
    DynamoDb {
        table: String,
        create_table: bool,
    },
    Postgres {
        url: String,
        table: String,
    },
    /// The session sealed into the cookie, no store at all.
    Cookie {
        key: String,
        previous: Vec<String>,
    },
}

pub struct AppConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub redirect_uri: String,
    pub port: u16,
    pub post_logout_redirect_uri: Option<String>,
    pub client_auth_post: bool,
    pub scopes: Option<Vec<String>>,
    /// `BACKCHANNEL_LOGOUT=1`: the OP can end sessions (needs a store).
    pub backchannel_logout: bool,
    pub store: StoreKind,
}

impl AppConfig {
    /// Collects every problem before failing, so one run lists all missing vars.
    pub fn from_env() -> Result<Self, String> {
        let mut problems = Vec::new();
        let mut required = |name: &str| match env::var(name) {
            Ok(v) if !v.is_empty() => v,
            _ => {
                problems.push(format!("{name} is required but not set"));
                String::new()
            }
        };
        let issuer = required("ISSUER");
        let client_id = required("CLIENT_ID");
        let client_secret = required("CLIENT_SECRET");
        let redirect_uri = required("REDIRECT_URI");
        let port_raw = required("PORT");
        let port = match port_raw.parse::<u16>() {
            Ok(p) => p,
            Err(_) => {
                if !port_raw.is_empty() {
                    problems.push(format!("PORT must be a port number, got {port_raw:?}"));
                }
                0
            }
        };

        let client_auth_post = match env::var("CLIENT_AUTH").as_deref() {
            Err(_) | Ok("basic") => false,
            Ok("post") => true,
            Ok(other) => {
                problems.push(format!("CLIENT_AUTH must be basic or post, got {other:?}"));
                false
            }
        };
        let store = match env::var("STORE").as_deref() {
            Err(_) | Ok("memory") => StoreKind::Memory,
            Ok("dynamodb") => StoreKind::DynamoDb {
                table: env::var("DYNAMODB_TABLE").unwrap_or_else(|_| "rp-bff-sessions".into()),
                create_table: env::var("DYNAMODB_CREATE_TABLE").is_ok_and(|v| v == "1"),
            },
            Ok("postgres") => match env::var("DATABASE_URL") {
                Ok(url) if !url.is_empty() => StoreKind::Postgres {
                    url,
                    table: env::var("POSTGRES_TABLE").unwrap_or_else(|_| "rp_bff".into()),
                },
                _ => {
                    problems.push("DATABASE_URL is required when STORE=postgres".into());
                    StoreKind::Memory
                }
            },
            Ok("cookie") => match env::var("COOKIE_KEY") {
                Ok(key) if !key.is_empty() => StoreKind::Cookie {
                    key,
                    previous: env::var("COOKIE_PREVIOUS_KEYS")
                        .map(|v| split_keys(&v))
                        .unwrap_or_default(),
                },
                _ => {
                    problems
                        .push("COOKIE_KEY (32 bytes, base64) is required when STORE=cookie".into());
                    StoreKind::Memory
                }
            },
            Ok(other) => {
                problems.push(format!(
                    "STORE must be memory, dynamodb, postgres or cookie, got {other:?}"
                ));
                StoreKind::Memory
            }
        };

        if !problems.is_empty() {
            return Err(problems.join("\n"));
        }
        Ok(Self {
            issuer,
            client_id,
            client_secret,
            redirect_uri,
            port,
            post_logout_redirect_uri: env::var("POST_LOGOUT_REDIRECT_URI").ok(),
            client_auth_post,
            scopes: env::var("SCOPES")
                .ok()
                .map(|s| s.split_whitespace().map(str::to_owned).collect()),
            backchannel_logout: env::var("BACKCHANNEL_LOGOUT").is_ok_and(|v| v == "1"),
            store,
        })
    }
}

/// `COOKIE_PREVIOUS_KEYS`: comma-separated, and an empty part (an empty
/// variable, a trailing comma) is not a key.
fn split_keys(list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::split_keys;

    #[test]
    fn empty_parts_are_not_keys() {
        assert_eq!(split_keys(""), Vec::<String>::new());
        assert_eq!(split_keys("a,b,"), ["a", "b"]);
        assert_eq!(split_keys(",a,,b"), ["a", "b"]);
        assert_eq!(split_keys(" a , b "), ["a", "b"]);
        assert_eq!(split_keys(" , "), Vec::<String>::new());
    }
}
