use crate::interface::error::Error;

#[async_trait::async_trait]
pub trait SecretStorePort: Send + Sync {
    async fn get_secret(&self, key: &str) -> Result<Option<String>, Error>;
}
