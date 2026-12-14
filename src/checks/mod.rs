//! Security check modules and the `Check` trait they implement.

pub mod cookies;
pub mod headers;

use crate::models::Finding;
use crate::scanner::FetchedResponse;

/// A single, self-contained security check.
///
/// Each check receives a `FetchedResponse` and returns any findings it
/// observed. Checks must not perform network I/O — they operate only on
/// the response handed to them. This keeps them trivially unit-testable.
pub trait Check {
    /// Stable name, used in the report's `checks_performed` list.
    fn name(&self) -> &'static str;

    /// Run the check against one response.
    fn run(&self, response: &FetchedResponse) -> Vec<Finding>;
}

pub use cookies::CookiesCheck;
pub use headers::HeadersCheck;
