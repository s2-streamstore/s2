//! Crockford base32, as used in the text form of IDs.

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CrockfordDecodeError {
    #[error("character {0:?} at index {1} is not lowercase Crockford base32")]
    InvalidCharacter(char, usize),
    #[error("the last character carries bits past the last whole byte")]
    TrailingBits,
}

/// Decodes unpadded lowercase Crockford base32 (`0-9`, `a-z` without `i`, `l`, `o`, `u`).
///
/// The first character holds the most significant bits. Uppercase and the aliases Crockford
/// allows when reading are rejected, so that every byte string has exactly one text form.
pub fn decode_crockford_lower(text: &str) -> Result<Vec<u8>, CrockfordDecodeError> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut acc, mut bits) = (0u16, 0u8);
    for (index, character) in text.chars().enumerate() {
        let symbol = match character {
            '0'..='9' => character as u8 - b'0',
            'a'..='h' => character as u8 - b'a' + 10,
            'j' | 'k' => character as u8 - b'j' + 18,
            'm' | 'n' => character as u8 - b'm' + 20,
            'p'..='t' => character as u8 - b'p' + 22,
            'v'..='z' => character as u8 - b'v' + 27,
            _ => return Err(CrockfordDecodeError::InvalidCharacter(character, index)),
        };
        acc = (acc << 5) | u16::from(symbol);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if acc != 0 {
        return Err(CrockfordDecodeError::TrailingBits);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_every_symbol_most_significant_first() {
        // The 32 symbols in order are the 5-bit values 0..=31, which pack into these 20 bytes.
        let mut expected = Vec::new();
        let (mut acc, mut bits) = (0u32, 0);
        for value in 0..32u32 {
            acc = (acc << 5) | value;
            bits += 5;
            while bits >= 8 {
                bits -= 8;
                expected.push((acc >> bits) as u8);
                acc &= (1 << bits) - 1;
            }
        }
        assert_eq!(
            decode_crockford_lower("0123456789abcdefghjkmnpqrstvwxyz"),
            Ok(expected)
        );
        assert_eq!(decode_crockford_lower("zw"), Ok(vec![0xff]));
        assert_eq!(decode_crockford_lower(""), Ok(vec![]));
    }

    #[test]
    fn rejects_text_with_another_form() {
        for (text, index) in [
            ("0O", 1),
            ("i0", 0),
            ("0l", 1),
            ("u0", 0),
            ("A0", 0),
            ("0-", 1),
        ] {
            let character = text.chars().nth(index).unwrap();
            assert_eq!(
                decode_crockford_lower(text),
                Err(CrockfordDecodeError::InvalidCharacter(character, index))
            );
        }
        // Two characters hold 10 bits; the low 2 must be zero.
        assert_eq!(
            decode_crockford_lower("zz"),
            Err(CrockfordDecodeError::TrailingBits)
        );
    }
}
