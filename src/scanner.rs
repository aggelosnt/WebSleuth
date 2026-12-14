//! HTTP fetching layer.
//!
//! This module owns the only place in WebSleuth that talks to the network.
//! It returns a `FetchedResponse`: a plain-data snapshot that checks operate
//! on. Keeping network I/O isolated makes checks easy to unit test with
//! synthetic responses.

use reqwest::header::{HeaderMap, ACCEPT};
use reqwest::redirect::Policy;
use url::Url;

use crate::config::ScanConfig;
use crate::error::{Result, WebSleuthError};

/// A single HTTP response captured for analysis.
#[derive(Debug, Clone)]
pub struct FetchedResponse {
    /// HTTP status code, e.g. 200.
    pub status: u16,

    /// Response headers, including multiple `Set-Cookie` values.
    pub headers: HeaderMap,

    /// Final URL after any followed redirects.
    pub final_url: Url,
}

/// Fetch the configured target once with the safety policy applied.
pub async fn fetch(config: &ScanConfig) -> Result<FetchedResponse> {
    let client = build_client(config)?;

    let response = client
        .get(config.target.clone())
        .header(
            ACCEPT,
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        )
        .send()
        .await?;

    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let final_url = response.url().clone();

    Ok(FetchedResponse {
        status,
        headers,
        final_url,
    })
}

fn build_client(config: &ScanConfig) -> Result<reqwest::Client> {
    let redirect_policy = if config.follow_redirects {
        let allowed_host = config
            .target
            .host_str()
            .ok_or_else(|| WebSleuthError::Config("target URL has no host".into()))?
            .to_ascii_lowercase();

        Policy::custom(move |attempt| {
            if attempt.previous().len() >= 5 {
                return attempt.error("too many redirects (max 5)");
            }

            let next_host = attempt.url().host_str().unwrap_or("").to_ascii_lowercase();

            if next_host != allowed_host {
                return attempt.error("redirect to a different host is blocked");
            }

            attempt.follow()
        })
    } else {
        Policy::none()
    };

    reqwest::Client::builder()
        .timeout(config.timeout)
        .connect_timeout(config.timeout)
        .user_agent(config.user_agent.clone())
        .redirect(redirect_policy)
        // Certificate validation stays enabled. We never call
        // `danger_accept_invalid_certs`.
        .build()
        .map_err(|e| WebSleuthError::HttpClientBuild(e.to_string()))
}
