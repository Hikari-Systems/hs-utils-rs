#[derive(Debug, Error)]
pub enum Error {
    #[error("data service call failed: {0}")]
    // ruleid: request-error-keeps-url
    Http(#[from] reqwest::Error),
    #[error(transparent)]
    // ok: request-error-keeps-url
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Error)]
pub enum Clean {
    #[error("data service call failed: {0}")]
    // ok: request-error-keeps-url
    Http(reqwest::Error),
}

impl From<reqwest::Error> for Clean {
    fn from(e: reqwest::Error) -> Self {
        Self::Http(e.without_url())
    }
}
