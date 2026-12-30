//! Operator-restricted one-shot CLI for an independently hosted witness.
//! No HTTP listener. Authentication is provided by the operator's SSH/OS policy.
#[cfg(unix)]
mod unix_cli {
    use std::{
        env,
        error::Error,
        fs,
        io::{self, Read},
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
    };
    use tl_collator_wire::{verify::Checkpoint, MAX_INPUT_BYTES};
    use tl_witness_service::{Config, WitnessService};

    type Result<T> = std::result::Result<T, Box<dyn Error>>;
    fn required(name: &str) -> Result<String> {
        let value = env::var(name).map_err(|_| format!("missing configured {name}"))?;
        if value.is_empty() {
            return Err(format!("empty configured {name}").into());
        }
        Ok(value)
    }
    fn restricted_dir(path: &Path) -> Result<()> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.permissions().mode() & 0o077 != 0 {
            return Err("witness directory must be a restricted real directory (0700)".into());
        }
        Ok(())
    }
    fn load_private_key(path: &Path, dir: &Path) -> Result<[u8; 32]> {
        let dir_uid = fs::symlink_metadata(dir)?.uid();
        let sym_meta = fs::symlink_metadata(path)?;
        if !sym_meta.file_type().is_file() {
            return Err("witness key file must be regular, restricted (0600), <=128 bytes".into());
        }
        let file = fs::File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 || metadata.len() > 128
        {
            return Err("witness key file must be regular, restricted (0600), <=128 bytes".into());
        }
        if metadata.uid() != dir_uid {
            return Err("witness key owner does not match store owner".into());
        }
        let mut raw = Vec::new();
        file.take(129).read_to_end(&mut raw)?;
        if raw.len() > 128 {
            raw.fill(0);
            let _ = std::hint::black_box(&raw);
            return Err("witness key file must be regular, restricted (0600), <=128 bytes".into());
        }
        let mut secret = [0u8; 32];
        let decode = (|| -> Result<()> {
            let text = std::str::from_utf8(&raw)?;
            let hex = text.trim();
            if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("witness key is not 32-byte hex".into());
            }
            for (i, b) in secret.iter_mut().enumerate() {
                *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)?;
            }
            Ok(())
        })();
        raw.fill(0);
        let _ = std::hint::black_box(&raw);
        decode?;
        Ok(secret)
    }
    trait OwnerId {
        fn uid(&self) -> u32;
    }
    impl OwnerId for fs::Metadata {
        fn uid(&self) -> u32 {
            use std::os::unix::fs::MetadataExt;
            MetadataExt::uid(self)
        }
    }

    pub fn run() -> Result<String> {
        let args: Vec<String> = env::args().skip(1).collect();
        let mode = args.first().ok_or("expected latest or cas command")?;
        if !(mode == "latest" && args.len() == 2 || mode == "cas" && args.len() == 5) {
            return Err(
                "usage: witnessctl latest <challenge> OR witnessctl cas <seq> <hash> <orders> <challenge>"
                    .into(),
            );
        }
        let directory = PathBuf::from(required("TL_WITNESS_DATA_DIR")?);
        restricted_dir(&directory)?;
        let keypath = PathBuf::from(required("TL_WITNESS_KEY_FILE")?);
        let mut private = load_private_key(&keypath, &directory)?;
        let config = Config {
            collator_id: required("TL_WITNESS_COLLATOR_ID")?,
            collator_pubkey: required("TL_WITNESS_COLLATOR_PUBKEY")?,
            network: required("TL_WITNESS_NETWORK")?,
            stream: required("TL_WITNESS_STREAM")?,
            epoch: required("TL_WITNESS_EPOCH")?.parse()?,
            max_entries: required("TL_WITNESS_MAX_ENTRIES")?.parse()?,
        };
        let service = WitnessService::open(&directory, config, &private);
        private.fill(0);
        let _ = std::hint::black_box(&private);
        let mut service = service?;
        if mode == "latest" {
            return Ok(service.attest_latest(&args[1])?);
        }
        WitnessService::validate_challenge(&args[4])?;
        let last_seq: u64 = args[1].parse()?;
        let last_hash = if last_seq == 0 && args[2] == "-" {
            String::new()
        } else {
            args[2].clone()
        };
        let expected = Checkpoint {
            last_seq,
            last_hash,
            seen_orders: args[3].parse()?,
        };
        // Only a single size-bounded complete signed entry is accepted from
        // authenticated stdin. No unbounded read_to_string / split lines.
        let mut bytes = Vec::new();
        io::stdin()
            .take(MAX_INPUT_BYTES as u64 + 2)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_INPUT_BYTES + 1 {
            return Err("entry too long".into());
        }
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
        }
        let entry = std::str::from_utf8(&bytes)?;
        if entry.is_empty()
            || entry.as_bytes().contains(&b'\n')
            || entry.as_bytes().contains(&b'\r')
        {
            return Err("invalid signed entry".into());
        }
        service.compare_and_swap(&expected, entry)?;
        Ok(service.attest_latest(&args[4])?)
    }
}
#[cfg(unix)]
fn main() {
    match unix_cli::run() {
        Ok(output) => println!("{output}"),
        Err(_) => {
            eprintln!("witnessctl: request refused");
            std::process::exit(1);
        }
    }
}
#[cfg(not(unix))]
fn main() {
    eprintln!("witnessctl: unsupported platform");
    std::process::exit(1);
}
