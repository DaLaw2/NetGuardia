use argon2::{Argon2, PasswordHash, PasswordHasher as Argon2PasswordHasherTrait, PasswordVerifier};

use crate::domain::identity::error::AuthError;
use crate::interface::error::Error;
use crate::interface::identity::password_hasher::PasswordHasher;

pub struct Argon2PasswordHasher;

impl PasswordHasher for Argon2PasswordHasher {
    fn hash_password(&self, password: &str) -> Result<String, Error> {
        let hash: PasswordHash = Argon2::default()
            .hash_password(password.as_bytes())
            .map_err(|_| AuthError::InvalidCredentials)?;
        Ok(hash.to_string())
    }

    fn verify_password(&self, password: &str, hash: &str) -> Result<bool, Error> {
        let parsed = PasswordHash::new(hash).map_err(|_| AuthError::InvalidCredentials)?;
        Ok(Argon2::default().verify_password(password.as_bytes(), &parsed).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::identity::auth_service::DUMMY_HASH;

    const ARGON2_V05_FIXTURE_PASSWORD: &str = "test-password";
    const ARGON2_V05_FIXTURE_HASH: &str =
        "$argon2id$v=19$m=19456,t=2,p=1$JuDirwnkyguVnoZmRmjmMw$Q/XSFQ5Ghn/olDS05YqPCmiy6W7b7rrVlyRAC121Vyc";

    #[test]
    fn verifies_hash_produced_by_argon2_v05() {
        let hasher = Argon2PasswordHasher;

        assert!(
            hasher
                .verify_password(ARGON2_V05_FIXTURE_PASSWORD, ARGON2_V05_FIXTURE_HASH)
                .unwrap()
        );
        assert!(
            !hasher
                .verify_password("wrong-password", ARGON2_V05_FIXTURE_HASH)
                .unwrap()
        );
    }

    #[test]
    fn dummy_hash_runs_a_full_verification() {
        assert!(
            !Argon2PasswordHasher
                .verify_password("any-password", DUMMY_HASH)
                .unwrap()
        );
    }

    #[test]
    fn new_hashes_keep_the_stored_phc_parameters() {
        let hash = Argon2PasswordHasher.hash_password("test-password").unwrap();

        assert!(
            hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "unexpected PHC prefix: {hash}"
        );
    }

    #[test]
    fn hashes_and_verifies_passwords() {
        let hasher = Argon2PasswordHasher;
        let hash = hasher.hash_password("mypassword123").unwrap();

        assert!(hasher.verify_password("mypassword123", &hash).unwrap());
        assert!(!hasher.verify_password("wrongpassword", &hash).unwrap());
    }

    #[test]
    fn uses_different_salts_for_same_password() {
        let hasher = Argon2PasswordHasher;
        let hash1 = hasher.hash_password("same").unwrap();
        let hash2 = hasher.hash_password("same").unwrap();

        assert_ne!(hash1, hash2);
        assert!(hasher.verify_password("same", &hash1).unwrap());
        assert!(hasher.verify_password("same", &hash2).unwrap());
    }

    #[test]
    fn invalid_hash_is_an_error() {
        let hasher = Argon2PasswordHasher;
        let result = hasher.verify_password("password", "not-a-valid-hash");

        assert!(result.is_err());
    }
}
