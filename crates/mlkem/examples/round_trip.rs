//! A complete ML-KEM-768 key exchange with the operating-system random
//! source, plus the other two parameter sets.
//!
//! Also used by the division scan in `CONFORMANCE.md`: built in release mode,
//! it links every public operation (including the methods that are generic
//! over the random source) after link-time optimisation, so its machine code
//! is the code a user's binary contains.

use latticegate_mlkem::{Error, SystemRandom, mlkem512, mlkem768, mlkem1024};

macro_rules! round_trip {
    ($module:ident) => {{
        let mut rng = SystemRandom;
        // Receiver.
        let dk = $module::DecapsulationKey::generate(&mut rng)?;
        let ek_bytes = dk.encapsulation_key().to_bytes();
        // Sender.
        let ek = $module::EncapsulationKey::from_bytes(&ek_bytes)?;
        let (ciphertext, sender_secret) = ek.encapsulate(&mut rng)?;
        // Receiver.
        let receiver_secret = dk.decapsulate_slice(&ciphertext)?;
        // Storage formats.
        let seed = dk.to_seed().ok_or(Error::InvalidLength)?;
        let restored = $module::DecapsulationKey::from_seed(&seed);
        let expanded =
            $module::DecapsulationKey::from_expanded_bytes(&*restored.to_expanded_bytes())?;
        let again = expanded.decapsulate(&ciphertext);
        receiver_secret.ct_eq(&sender_secret).declassify()
            && again.ct_eq(&sender_secret).declassify()
    }};
}

fn main() -> Result<(), Error> {
    let all_agree = round_trip!(mlkem512) && round_trip!(mlkem768) && round_trip!(mlkem1024);
    assert!(all_agree, "shared secrets differ");
    Ok(())
}
