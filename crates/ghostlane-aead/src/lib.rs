//! AES-GCM and ChaCha20-Poly1305 from the library that is the faster one on
//! this processor.
//!
//! Two of them are in the process: aws-lc-rs, and *ring*, which rustls and
//! quinn can run on as well. Their ChaCha20-Poly1305 costs the same. Their
//! AES-GCM does not, on x86-64: aws-lc has one for AVX-512, though not on
//! Windows, and one that takes 16 bytes at a time everywhere else. *ring* has
//! none for AVX-512 and one that takes 32 bytes at a time (VAES with AVX2).
//! Most home computers of the last years are that case: Intel's from the 12th
//! generation on, AMD's Ryzen 5000. AES-128-GCM on records of 16 KiB, in
//! milliseconds a gigabyte to seal:
//!
//! | processor                     | aws-lc | *ring* |
//! | ----------------------------- | -----: | -----: |
//! | EPYC 7763 (VAES, no AVX-512)  |    241 |    126 |
//! | EPYC 9V45 (AVX-512)           |     40 |     81 |
//! | Xeon 6975P-C (AVX-512)        |     54 |     82 |
//! | AVX-512 under Windows         |    182 |    108 |
//! | EPYC without VAES             |    195 |    195 |
//! | Neoverse V3                   |    221 |    308 |

#![warn(missing_docs)]

use std::fmt;
use std::mem::MaybeUninit;
use std::sync::OnceLock;

use zeroize::Zeroize as _;

/// The length of the tag behind what a [`Key`] sealed.
pub const TAG_LEN: usize = 16;

/// A library with AES-GCM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Library {
    /// `aws_lc_rs`
    AwsLc,
    /// `ring`
    Ring,
}

impl Library {
    /// The one whose AES-GCM is the faster on this processor.
    pub fn fastest() -> Self {
        static FASTEST: OnceLock<Library> = OnceLock::new();
        *FASTEST.get_or_init(|| {
            #[cfg(target_arch = "x86_64")]
            {
                use std::arch::is_x86_feature_detected as has;
                let wide = has!("vaes") && has!("vpclmulqdq") && has!("avx") && has!("avx2");
                let widest =
                    has!("avx512f") && has!("avx512dq") && has!("avx512bw") && has!("avx512vl");
                Self::with(wide, widest && !cfg!(windows))
            }
            #[cfg(not(target_arch = "x86_64"))]
            Self::AwsLc
        })
    }

    /// The faster one where AES comes in registers of 32 bytes (`wide`), and
    /// where aws-lc has those of 64 (`widest`).
    #[cfg(any(target_arch = "x86_64", test))]
    fn with(wide: bool, widest: bool) -> Self {
        if wide && !widest {
            Self::Ring
        } else {
            Self::AwsLc
        }
    }
}

/// What a [`Key`] seals with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    /// AES-128-GCM, a key of 16 bytes.
    Aes128Gcm,
    /// AES-256-GCM, a key of 32 bytes.
    Aes256Gcm,
    /// ChaCha20-Poly1305 with the nonce of RFC 8439, a key of 32 bytes.
    ChaCha20Poly1305,
}

/// A key has the wrong length, or what was to be opened is not what was
/// sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the AEAD refused its key or its input")
    }
}

impl std::error::Error for Refused {}

/// A key of one [`Cipher`], wiped when it is dropped. Its user answers for
/// never sealing twice under one nonce.
pub struct Key(Inner);

enum Inner {
    AwsLc(aws_lc_rs::aead::LessSafeKey),
    Ring(RingKey),
}

impl Key {
    /// `key` for `cipher`: [`Refused`] when it is not as long as that takes.
    pub fn new(cipher: Cipher, key: &[u8]) -> Result<Self, Refused> {
        let library = match cipher {
            Cipher::Aes128Gcm | Cipher::Aes256Gcm => Library::fastest(),
            Cipher::ChaCha20Poly1305 => Library::AwsLc,
        };
        Self::of(library, cipher, key)
    }

    fn of(library: Library, cipher: Cipher, key: &[u8]) -> Result<Self, Refused> {
        Ok(Self(match library {
            Library::AwsLc => {
                use aws_lc_rs::aead;
                let algorithm = match cipher {
                    Cipher::Aes128Gcm => &aead::AES_128_GCM,
                    Cipher::Aes256Gcm => &aead::AES_256_GCM,
                    Cipher::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
                };
                let key = aead::UnboundKey::new(algorithm, key).map_err(|_| Refused)?;
                Inner::AwsLc(aead::LessSafeKey::new(key))
            }
            Library::Ring => {
                use ring::aead;
                let algorithm = match cipher {
                    Cipher::Aes128Gcm => &aead::AES_128_GCM,
                    Cipher::Aes256Gcm => &aead::AES_256_GCM,
                    Cipher::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
                };
                let key = aead::UnboundKey::new(algorithm, key).map_err(|_| Refused)?;
                Inner::Ring(RingKey::new(aead::LessSafeKey::new(key)))
            }
        }))
    }

    /// Encrypts `data` in place. Its tag, which this returns, belongs behind
    /// it. After a refusal `data` may be anything.
    pub fn seal(
        &self,
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
    ) -> Result<[u8; TAG_LEN], Refused> {
        let mut bytes = [0; TAG_LEN];
        match &self.0 {
            Inner::AwsLc(key) => {
                use aws_lc_rs::aead::{Aad, Nonce};
                let nonce = Nonce::assume_unique_for_key(*nonce);
                let tag = key.seal_in_place_separate_tag(nonce, Aad::from(aad), data);
                bytes.copy_from_slice(tag.map_err(|_| Refused)?.as_ref());
            }
            Inner::Ring(key) => {
                use ring::aead::{Aad, Nonce};
                let nonce = Nonce::assume_unique_for_key(*nonce);
                let tag = key
                    .get()
                    .seal_in_place_separate_tag(nonce, Aad::from(aad), data);
                bytes.copy_from_slice(tag.map_err(|_| Refused)?.as_ref());
            }
        }
        Ok(bytes)
    }

    /// Decrypts `data`, which ends with its tag, in place, and returns how
    /// much of it is the plaintext. After a refusal `data` may be anything,
    /// what an attacker wrote decrypted included: it is not to be used.
    pub fn open(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> Result<usize, Refused> {
        let plain = match &self.0 {
            Inner::AwsLc(key) => {
                use aws_lc_rs::aead::{Aad, Nonce};
                let nonce = Nonce::assume_unique_for_key(*nonce);
                key.open_in_place(nonce, Aad::from(aad), data)
                    .map_err(|_| Refused)?
            }
            Inner::Ring(key) => {
                use ring::aead::{Aad, Nonce};
                let nonce = Nonce::assume_unique_for_key(*nonce);
                key.get()
                    .open_in_place(nonce, Aad::from(aad), data)
                    .map_err(|_| Refused)?
            }
        };
        Ok(plain.len())
    }
}

/// A key of *ring*, which holds its key schedule in itself and leaves it
/// where it was when it is dropped. aws-lc wipes its own.
struct RingKey(Box<MaybeUninit<ring::aead::LessSafeKey>>);

// Nothing is left undone when only its bytes are wiped.
const _: () = assert!(!std::mem::needs_drop::<ring::aead::LessSafeKey>());

impl RingKey {
    fn new(key: ring::aead::LessSafeKey) -> Self {
        Self(Box::new(MaybeUninit::new(key)))
    }

    fn get(&self) -> &ring::aead::LessSafeKey {
        // SAFETY: `new` wrote it, and nothing but the drop wipes it.
        unsafe { self.0.assume_init_ref() }
    }
}

impl Drop for RingKey {
    fn drop(&mut self) {
        let len = size_of::<ring::aead::LessSafeKey>();
        let start = self.0.as_mut_ptr().cast::<MaybeUninit<u8>>();
        // SAFETY: these are the bytes of the box, which `self` alone holds,
        // and `MaybeUninit` takes any.
        unsafe { std::slice::from_raw_parts_mut(start, len) }.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use aes_gcm::aead::AeadInOut;
    use aes_gcm::{Aes128Gcm, Aes256Gcm, KeyInit};
    use chacha20poly1305::ChaCha20Poly1305;

    use super::*;

    #[test]
    fn the_library_with_the_widest_registers_is_the_fastest() {
        for (wide, widest, fastest) in [
            (false, false, Library::AwsLc),
            (true, false, Library::Ring),
            (true, true, Library::AwsLc),
        ] {
            assert_eq!(Library::with(wide, widest), fastest);
        }
    }

    /// Both libraries against a third.
    fn seals_and_opens_like<C: AeadInOut + KeyInit>(cipher: Cipher, key: &[u8]) {
        let reference = C::new_from_slice(key).unwrap();
        for library in [Library::AwsLc, Library::Ring] {
            let key = Key::of(library, cipher, key).unwrap();
            for size in [0, 1, 16, 255, 1200, 16 * 1024 + 1, 65535] {
                for aad in [b"".as_slice(), b"a header"] {
                    let mut nonce = [size as u8; 12];
                    nonce[0] = aad.len() as u8;
                    let plain: Vec<u8> = (0..size).map(|at| (at % 251) as u8).collect();
                    let mut expected = plain.clone();
                    let by_type = nonce.as_slice().try_into().unwrap();
                    reference
                        .encrypt_in_place(by_type, aad, &mut expected)
                        .unwrap();

                    let mut sealed = plain.clone();
                    let tag = key.seal(&nonce, aad, &mut sealed).unwrap();
                    sealed.extend_from_slice(&tag);
                    assert!(sealed == expected, "{library:?} {cipher:?} {size}");
                    for wrong in [0, sealed.len() / 2, sealed.len() - 1] {
                        let mut broken = sealed.clone();
                        broken[wrong] ^= 1;
                        assert_eq!(key.open(&nonce, aad, &mut broken), Err(Refused));
                    }
                    assert_eq!(key.open(&nonce, aad, &mut sealed), Ok(size));
                    assert!(sealed[..size] == plain, "{library:?} {cipher:?} {size}");
                }
            }
            assert_eq!(key.open(&[0; 12], b"", &mut [0; 15]), Err(Refused));
        }
    }

    #[test]
    fn both_libraries_seal_and_open_as_the_standards_say() {
        seals_and_opens_like::<Aes128Gcm>(Cipher::Aes128Gcm, &[7; 16]);
        seals_and_opens_like::<Aes256Gcm>(Cipher::Aes256Gcm, &[7; 32]);
        seals_and_opens_like::<ChaCha20Poly1305>(Cipher::ChaCha20Poly1305, &[7; 32]);
    }

    #[test]
    fn a_key_of_another_length_is_refused() {
        for library in [Library::AwsLc, Library::Ring] {
            for (cipher, len) in [
                (Cipher::Aes128Gcm, 32),
                (Cipher::Aes256Gcm, 16),
                (Cipher::ChaCha20Poly1305, 31),
            ] {
                assert!(Key::of(library, cipher, &vec![1; len]).is_err());
            }
        }
    }
}
