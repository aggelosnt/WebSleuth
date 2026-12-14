//! Cookie attribute analysis.

use reqwest::header::SET_COOKIE;

use crate::checks::Check;
use crate::models::{Category, Finding, Severity};
use crate::scanner::FetchedResponse;

/// Inspects cookies set by the response for common security attributes.
pub struct CookiesCheck;

impl Check for CookiesCheck {
    fn name(&self) -> &'static str {
        "cookie-security"
    }

    fn run(&self, response: &FetchedResponse) -> Vec<Finding> {
        let cookies: Vec<&str> = response
            .headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();

        if cookies.is_empty() {
            return Vec::new();
        }

        let mut findings = Vec::new();

        if response.final_url.scheme() == "https" {
            add_missing_attribute(
                &mut findings,
                &cookies,
                "secure",
                "cookie.missing.secure",
                "Cookie missing Secure attribute",
                "Secure",
                "Send cookies with the Secure attribute so browsers only transmit \
                 them over HTTPS.",
            );
        }

        add_missing_attribute(
            &mut findings,
            &cookies,
            "httponly",
            "cookie.missing.httponly",
            "Cookie missing HttpOnly attribute",
            "HttpOnly",
            "Set HttpOnly on cookies that do not need to be read by client-side scripts.",
        );
        add_missing_attribute(
            &mut findings,
            &cookies,
            "samesite",
            "cookie.missing.samesite",
            "Cookie missing SameSite attribute",
            "SameSite",
            "Set an appropriate SameSite value, such as Lax or Strict, to reduce \
             cross-site request risks.",
        );

        findings
    }
}

fn add_missing_attribute(
    findings: &mut Vec<Finding>,
    cookies: &[&str],
    attribute: &str,
    id: &str,
    title: &str,
    display_attribute: &str,
    remediation: &str,
) {
    let missing = cookies
        .iter()
        .filter(|cookie| !has_attribute(cookie, attribute))
        .count();

    if missing > 0 {
        findings.push(
            Finding::new(
                id,
                title,
                Severity::Low,
                Category::Cookies,
                format!(
                    "{missing} of {} cookie(s) do not set the {display_attribute} attribute.",
                    cookies.len()
                ),
            )
            .with_remediation(remediation),
        );
    }
}

fn has_attribute(cookie: &str, name: &str) -> bool {
    cookie.split(';').skip(1).any(|attribute| {
        attribute
            .trim()
            .split('=')
            .next()
            .is_some_and(|key| key.trim().eq_ignore_ascii_case(name))
    })
}

#[cfg(test)]
mod tests {
    use reqwest::header::{HeaderMap, HeaderValue, SET_COOKIE};
    use url::Url;

    use super::*;

    fn response(url: &str, set_cookies: &[&str]) -> FetchedResponse {
        let mut headers = HeaderMap::new();
        for cookie in set_cookies {
            headers.append(SET_COOKIE, HeaderValue::from_str(cookie).unwrap());
        }
        FetchedResponse {
            status: 200,
            headers,
            final_url: Url::parse(url).unwrap(),
        }
    }

    #[test]
    fn reports_missing_attributes_without_exposing_cookie_values() {
        let response = response("https://localhost/", &["session=secret"]);
        let findings = CookiesCheck.run(&response);

        assert_eq!(findings.len(), 3);
        assert!(findings
            .iter()
            .all(|finding| !finding.description.contains("secret")));
    }

    #[test]
    fn accepts_attributes_case_insensitively() {
        let response = response(
            "https://localhost/",
            &["session=secret; secure; HTTPONLY; samesite=Lax"],
        );

        assert!(CookiesCheck.run(&response).is_empty());
    }

    #[test]
    fn does_not_check_secure_attribute_for_http_responses() {
        let response = response("http://localhost/", &["session=secret"]);
        let findings = CookiesCheck.run(&response);

        assert_eq!(findings.len(), 2);
        assert!(findings
            .iter()
            .all(|finding| finding.id != "cookie.missing.secure"));
    }
}
