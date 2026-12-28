fn cypher(name: &str, qv: &str) {
    // ruleid: cypher-quoted-placeholder
    let a = format!("MATCH (n:Term) WHERE n.name = '{name}' RETURN n.id AS id");
    // ok: cypher-quoted-placeholder
    let b = format!("MATCH (n:Term) WHERE n.name = {} RETURN n.id AS id", lit_str(name));
    // ok: cypher-quoted-placeholder
    let c = format!("unknown label, got: '{name}'");
    // ok: cypher-quoted-placeholder
    let sql = format!("UPDATE spec SET {col} = NULL FROM extra e WHERE e.col = '{col}'");
    // ruleid: vector-score-descending
    let d = "CALL db.idx.vector.queryNodes('Chunk', 'embedding', 10, $qv) YIELD node, score RETURN node.id ORDER BY score DESC";
    // ok: vector-score-descending
    let e = "CALL db.idx.vector.queryNodes('Chunk', 'embedding', 10, $qv) YIELD node, score RETURN node.id ORDER BY score ASC";
    // ruleid: vecf32-wrapped-twice
    let f = format!("CALL db.idx.vector.queryNodes('Chunk', 'embedding', 10, vecf32({}))", vecf32_literal(qv));
    // ok: vecf32-wrapped-twice
    let g = format!("CALL db.idx.vector.queryNodes('Chunk', 'embedding', 10, {})", vecf32_literal(qv));
    // ruleid: embedding-projected
    let h = "MATCH (c:Chunk) RETURN c.id, c.embedding";
    // ok: embedding-projected
    let i = "MATCH (c:Chunk) WHERE c.embedding IS NOT NULL RETURN c.id";
    // ruleid: embedding-input-type-not-query
    let j = json!({ "input_type": "document" });
    // ok: embedding-input-type-not-query
    let k = json!({ "input_type": "query" });
}

fn plain(graph: &str, q: &str) -> redis::Cmd {
    let mut c = redis::Cmd::new();
    // ruleid: graph-query-without-compact
    redis::cmd("GRAPH.RO_QUERY").arg(graph).arg(q).clone()
}

fn compact(graph: &str, q: &str) -> redis::Cmd {
    // ok: graph-query-without-compact
    redis::cmd("GRAPH.RO_QUERY").arg(graph).arg(q).arg("--compact").clone()
}
