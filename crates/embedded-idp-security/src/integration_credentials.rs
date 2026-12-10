use embedded_idp_core::{
    access::integration_credentials::{CredentialError, CredentialGenerator},
    IdGenerator, SecretString, UuidV7IdGenerator,
};
use rand_core::{OsRng, RngCore};

#[derive(Clone, Copy, Default)]
pub struct RandomCredentialGenerator;
impl CredentialGenerator for RandomCredentialGenerator {
    fn new_id(&self) -> String {
        UuidV7IdGenerator.next_id("integration")
    }
    fn new_secret(&self) -> Result<SecretString, CredentialError> {
        let mut bytes = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut bytes)
            .map_err(|_| CredentialError::Unavailable)?;
        Ok(SecretString::new(
            bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn integration_credentials_generate_independent_256_bit_values() {
        let first = RandomCredentialGenerator.new_secret().unwrap();
        assert_eq!(first.expose_secret().len(), 64);
        assert!(first.expose_secret().bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(first, RandomCredentialGenerator.new_secret().unwrap());
    }
}
