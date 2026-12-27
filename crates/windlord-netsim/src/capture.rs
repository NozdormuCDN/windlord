use std::io::{Read, Write};

use sha2::{Digest, Sha256};

#[doc = "Streaming capture of deterministic network outcomes. Use buffered file handles."]
pub enum Capture<'a> {
    #[doc = "Evaluate the configured link directly."]
    Live,
    #[doc = "Write packet outcomes and queue observations."]
    Record(&'a mut dyn Write),
    #[doc = "Use recorded outcomes and verify the sender's exact event sequence."]
    Replay(&'a mut dyn Read),
}

impl Capture<'_> {
    pub(crate) fn value(
        &mut self,
        tick: u64,
        event: &[u8],
        generate: impl FnOnce() -> u64,
    ) -> Result<u64, String> {
        let digest = |value: [u8; 8]| -> [u8; 32] {
            Sha256::new()
                .chain_update(tick.to_le_bytes())
                .chain_update(event)
                .chain_update(value)
                .finalize()
                .into()
        };
        match self {
            Self::Live => Ok(generate()),
            Self::Record(writer) => {
                let value = generate();
                let bytes = value.to_le_bytes();
                writer
                    .write_all(&bytes)
                    .and_then(|()| writer.write_all(&digest(bytes)))
                    .map_err(|e| format!("record at tick {tick}: {e}"))?;
                Ok(value)
            }
            Self::Replay(reader) => {
                let mut bytes = [0; 8];
                let mut expected = [0; 32];
                reader
                    .read_exact(&mut bytes)
                    .and_then(|()| reader.read_exact(&mut expected))
                    .map_err(|e| format!("replay at tick {tick}: {e}"))?;
                if expected != digest(bytes) {
                    return Err(format!("replay mismatch at tick {tick}"));
                }
                Ok(u64::from_le_bytes(bytes))
            }
        }
    }

    pub(crate) fn finish(self) -> Result<(), String> {
        match self {
            Self::Live => Ok(()),
            Self::Record(writer) => writer.flush().map_err(|e| e.to_string()),
            Self::Replay(reader) => match reader.read(&mut [0]).map_err(|e| e.to_string())? {
                0 => Ok(()),
                _ => Err("trailing data in recording".into()),
            },
        }
    }
}
