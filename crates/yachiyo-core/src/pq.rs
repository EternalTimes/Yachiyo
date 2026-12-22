// SPDX-License-Identifier: AGPL-3.0-only

//! Pure-Rust post-quantum hybrid TLS 1.3 key exchange (`X25519MLKEM768`, IANA `0x11ec`)
//! per ADR-003 (`AGPL-3.0-only` without OpenSSL/aws-lc-sys linking exceptions).
//!
//! Wire format follows IETF `draft-ietf-tls-ecdhe-mlkem`:
//! - Client key share (`1216` bytes): `ML-KEM-768 EncapsulationKey (1184B) || X25519 public (32B)`
//! - Server key share (`1120` bytes): `ML-KEM-768 Ciphertext (1088B) || X25519 public (32B)`
//! - Shared secret (`64` bytes): `ML-KEM-768 shared secret (32B) || X25519 shared secret (32B)`
//!
//! Combines `ring`'s `X25519` (`Apache-2.0 AND ISC`) with RustCrypto's FIPS 203 `ml-kem`
//! (`Apache-2.0 OR MIT`), zeroizing ephemeral ML-KEM secrets on drop.

use ml_kem::{
    B32, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768, Seed,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

/// Byte length of an ML-KEM-768 encapsulation (public) key.
pub const MLKEM768_EK_LEN: usize = 1184;
/// Byte length of an ML-KEM-768 ciphertext.
pub const MLKEM768_CT_LEN: usize = 1088;
/// Byte length of an X25519 public key share.
pub const X25519_PUB_LEN: usize = 32;
/// Total client key share size for `X25519MLKEM768` (`1184 + 32 = 1216` bytes).
pub const CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_PUB_LEN;
/// Total server key share size for `X25519MLKEM768` (`1088 + 32 = 1120` bytes).
pub const SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_PUB_LEN;

/// Static [`SupportedKxGroup`] implementing hybrid `X25519MLKEM768` (`0x11ec`).
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768Group;

#[derive(Debug)]
struct X25519MlKem768Group;

struct ActiveX25519MlKem768 {
    classical: Box<dyn ActiveKeyExchange>,
    mlkem_dk: DecapsulationKey<MlKem768>,
    combined_pub_key: Vec<u8>,
}

fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    let rng = SystemRandom::new();
    rng.fill(buf)
        .map_err(|_| Error::General("system CSPRNG failure during ML-KEM-768 keygen".into()))
}

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = rustls::crypto::ring::kx_group::X25519.start()?;

        let mut seed_bytes = [0u8; 64];
        fill_random(&mut seed_bytes)?;
        let seed = Seed::from(seed_bytes);
        // Zeroize stack copy of seed immediately after constructing DecapsulationKey.
        seed_bytes.fill(0);

        let mlkem_dk = DecapsulationKey::<MlKem768>::from_seed(seed);
        let ek_bytes = mlkem_dk.encapsulation_key().to_bytes();
        let cl_pub = classical.pub_key();

        let mut combined_pub_key = Vec::with_capacity(CLIENT_SHARE_LEN);
        combined_pub_key.extend_from_slice(ek_bytes.as_slice());
        combined_pub_key.extend_from_slice(cl_pub);

        Ok(Box::new(ActiveX25519MlKem768 {
            classical,
            mlkem_dk,
            combined_pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != CLIENT_SHARE_LEN {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }

        let (ek_slice, cl_slice) = client_share.split_at(MLKEM768_EK_LEN);
        let ek_arr = ek_slice
            .try_into()
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        let ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;

        let cl = rustls::crypto::ring::kx_group::X25519.start_and_complete(cl_slice)?;

        let mut m_bytes = [0u8; 32];
        fill_random(&mut m_bytes)?;
        let m = B32::from(m_bytes);
        m_bytes.fill(0);

        let (ct, pq_ss) = ek.encapsulate_deterministic(&m);

        let mut combined_pub_key = Vec::with_capacity(SERVER_SHARE_LEN);
        combined_pub_key.extend_from_slice(ct.as_slice());
        combined_pub_key.extend_from_slice(&cl.pub_key);

        let mut combined_secret = Vec::with_capacity(64);
        combined_secret.extend_from_slice(pq_ss.as_slice());
        combined_secret.extend_from_slice(cl.secret.secret_bytes());

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: combined_pub_key,
            secret: SharedSecret::from(combined_secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != SERVER_SHARE_LEN {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }

        let (ct_slice, cl_slice) = peer_pub_key.split_at(MLKEM768_CT_LEN);
        let ct: Ciphertext<MlKem768> = ct_slice
            .try_into()
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;

        let cl_secret = self.classical.complete(cl_slice)?;
        let pq_secret = self.mlkem_dk.decapsulate(&ct);

        let mut combined_secret = Vec::with_capacity(64);
        combined_secret.extend_from_slice(pq_secret.as_slice());
        combined_secret.extend_from_slice(cl_secret.secret_bytes());

        Ok(SharedSecret::from(combined_secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x25519mlkem768_roundtrip_and_share_sizes() {
        assert_eq!(X25519MLKEM768.name(), NamedGroup::X25519MLKEM768);
        assert!(X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));

        let client = X25519MLKEM768.start().expect("client start");
        assert_eq!(client.pub_key().len(), CLIENT_SHARE_LEN);

        let (cl_group, cl_pub) = client.hybrid_component().expect("hybrid component");
        assert_eq!(cl_group, NamedGroup::X25519);
        assert_eq!(cl_pub.len(), X25519_PUB_LEN);

        let server = X25519MLKEM768
            .start_and_complete(client.pub_key())
            .expect("server encapsulate");
        assert_eq!(server.group, NamedGroup::X25519MLKEM768);
        assert_eq!(server.pub_key.len(), SERVER_SHARE_LEN);
        assert_eq!(server.secret.secret_bytes().len(), 64);

        let client_secret = client
            .complete(&server.pub_key)
            .expect("client decapsulate");
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn test_x25519mlkem768_hybrid_classical_fallback() {
        let client = X25519MLKEM768.start().expect("client start");
        let (_, cl_pub) = client.hybrid_component().expect("hybrid component");
        let cl_pub_owned = cl_pub.to_vec();

        let server = rustls::crypto::ring::kx_group::X25519
            .start_and_complete(&cl_pub_owned)
            .expect("classical server X25519");
        let client_secret = client
            .complete_hybrid_component(&server.pub_key)
            .expect("classical fallback complete");
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn test_x25519mlkem768_rejects_malformed_shares() {
        assert!(X25519MLKEM768.start_and_complete(&[0u8; 32]).is_err());
        assert!(
            X25519MLKEM768
                .start_and_complete(&[0u8; CLIENT_SHARE_LEN + 1])
                .is_err()
        );

        let client = X25519MLKEM768.start().expect("client start");
        assert!(client.complete(&[0u8; 16]).is_err());

        // All-zero X25519 peer share (small-order point) must be rejected by ring::X25519
        let client2 = X25519MLKEM768.start().expect("client start");
        assert!(client2.complete(&[0u8; SERVER_SHARE_LEN]).is_err());
    }
}
