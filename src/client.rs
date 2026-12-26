use anyhow::Result;

pub(crate) async fn check_http_response(resp: reqwest::Response, label: &str) -> Result<String> {
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        anyhow::bail!("{} failed (HTTP {}): {}", label, status, body);
    }
    Ok(body)
}

pub(crate) async fn fetch_challenge(client: &reqwest::Client, address: &str) -> Result<String> {
    let challenge_resp = check_http_response(
        client.get(format!("{}/handshake", address)).send().await?,
        "Handshake",
    )
    .await?;

    if !challenge_resp.starts_with("CHALLENGE:") {
        anyhow::bail!("Invalid handshake response from host");
    }

    let nonce_hex = challenge_resp["CHALLENGE:".len()..].trim().to_string();
    let nonce_bytes = hex::decode(&nonce_hex)
        .map_err(|_| anyhow::anyhow!("Invalid nonce hex from host"))?;
    if nonce_bytes.len() != 32 {
        anyhow::bail!("Handshake nonce must be 32 bytes");
    }
    Ok(nonce_hex)
}
