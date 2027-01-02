fn captured(&self, nct_id: &str) -> String {
    // ruleid: path-segment-not-encoded
    format!("{}/studies/{nct_id}", self.base_url)
}

fn encoded(&self, nct_id: &str) -> String {
    // ok: path-segment-not-encoded
    format!("{}/studies/{}", self.base_url, urlencoding::encode(nct_id))
}

fn encoded_first(&self, nct_id: &str) -> String {
    let id_enc = urlencoding::encode(nct_id);
    // ok: path-segment-not-encoded
    format!("{}/studies/{id_enc}", self.base_url)
}

fn positional(state: &AppState, id: &str) -> String {
    // ruleid: path-segment-not-encoded
    format!("{}/api/secret/{}", base(state), id)
}

fn positional_encoded(state: &AppState, id: &str) -> String {
    // ok: path-segment-not-encoded
    format!("{}/api/secret/{}", base(state), urlenc(id))
}

fn no_id(&self) -> String {
    // ok: path-segment-not-encoded
    format!("{}/studies", self.base_url)
}

#[cfg(test)]
mod tests {
    fn url(base: &str, id: &str) -> String {
        // ok: path-segment-not-encoded
        format!("{base}/studies/{id}")
    }
}
