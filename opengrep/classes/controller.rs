fn sites(r: Result<Vec<Site>, DataError>) -> async_graphql::Result<Vec<Site>> {
    // ruleid: raw-error-in-graphql
    r.map_err(|e| async_graphql::Error::new(e.to_string()))
}

fn loader(e: LoadError) -> async_graphql::Error {
    // ruleid: raw-error-in-graphql
    async_graphql::Error::new(format!("{e}"))
}

fn coded(e: OpError) -> async_graphql::Error {
    // ok: raw-error-in-graphql
    async_graphql::Error::new(e.to_string()).extend_with(|_, x| x.set("code", "INVALID"))
}

fn fixed(r: Result<Site, DataError>) -> async_graphql::Result<Site> {
    // ok: raw-error-in-graphql
    r.map_err(|_| async_graphql::Error::new("site not found"))
}

fn by_code(e: OpError) -> async_graphql::Error {
    // ok: raw-error-in-graphql
    async_graphql::Error::new(e.code().to_string())
}

#[cfg(test)]
mod tests {
    fn helper(e: OpError) -> async_graphql::Error {
        // ok: raw-error-in-graphql
        async_graphql::Error::new(e.to_string())
    }
}
