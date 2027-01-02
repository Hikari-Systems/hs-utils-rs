fn clients(policy: EgressPolicy, guarded: GuardedClient, url: &str) {
    // ruleid: unguarded-http-client
    let client = Client::builder().timeout(TIMEOUT).build()?;
    // ruleid: unguarded-http-client
    let client = reqwest::Client::new();
    // ruleid: unguarded-http-client
    let page = reqwest::get(url).await?;
    // ruleid: unguarded-http-client
    let page = guarded.unchecked().get(url);
    // ok: unguarded-http-client
    let guarded = policy.client(reqwest::Client::builder().timeout(TIMEOUT), 5)?;
    // ok: unguarded-http-client
    let page = guarded.get(url)?;
}

#[cfg(test)]
mod tests {
    fn caller() -> reqwest::Client {
        // ok: unguarded-http-client
        reqwest::Client::new()
    }
}
