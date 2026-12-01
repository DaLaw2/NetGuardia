use macros::traceable;

traceable! {
    CryptoError {
        #[no_source]
        #[error("Master key not available")]
        MasterKeyUnavailable => tracing::Level::WARN,
    }
}
