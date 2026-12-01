use std::io;
use std::path::Path;

#[async_trait::async_trait]
pub trait ModelPromotionStore: Send + Sync {
    async fn rename(&self, src: &Path, dst: &Path) -> io::Result<()>;
    async fn sha256_file(&self, path: &Path) -> io::Result<String>;
}
