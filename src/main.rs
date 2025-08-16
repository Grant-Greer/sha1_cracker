use sha1::Digest;
use std::{
    env,
    error::Error,
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

use indicatif::{ProgressBar, ProgressStyle};
use subtle::ConstantTimeEq;
use thiserror::Error;

const SHA1_HEX_STRING_LENGTH: usize = 40;

#[derive(Error, Debug)]
pub enum CrackerError {
    #[error("Invalid arguments: {0}")]
    InvalidArguments(String),
    #[error("Invalid SHA1 hash format: expected 40 hexadecimal characters")]
    InvalidHashFormat,
    #[error("Failed to read wordlist: {0}")]
    WordlistError(#[from] std::io::Error),
    #[error("Invalid hex encoding in hash: {0}")]
    InvalidHexEncoding(#[from] hex::FromHexError),
}

struct Config {
    wordlist_path: String,
    target_hash: Vec<u8>,
    show_progress: bool,
}

impl Config {
    fn from_args(mut args: Vec<String>) -> Result<Config, CrackerError> {
        args.remove(0);

        let show_progress = args.contains(&"--progress".to_string());
        args.retain(|arg| arg != "--progress");

        if args.len() != 2 {
            return Err(CrackerError::InvalidArguments(
                "Usage: sha1_cracker [--progress] <wordlist.txt> <sha1_hash>".to_string(),
            ));
        }

        let wordlist_path = args[0].clone();
        let target_hash = validate_hash(&args[1])?;

        if !Path::new(&wordlist_path).exists() {
            return Err(CrackerError::WordlistError(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("Wordlist file not found: {}", wordlist_path),
            )));
        }

        Ok(Config {
            wordlist_path,
            target_hash,
            show_progress,
        })
    }
}

fn validate_hash(hash: &str) -> Result<Vec<u8>, CrackerError> {
    let hash = hash.trim();

    if hash.len() != SHA1_HEX_STRING_LENGTH {
        return Err(CrackerError::InvalidHashFormat);
    }

    hex::decode(hash).map_err(CrackerError::InvalidHexEncoding)
}

fn crack_hash(config: &Config) -> Result<Option<String>, CrackerError> {
    let file = File::open(&config.wordlist_path)?;
    let reader = BufReader::new(file);

    let progress_bar = if config.show_progress {
        let file_size = file.metadata().unwrap_or_default().len();
        let pb = ProgressBar::new(file_size);
        pb.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {bytes}/{total_bytes} ({eta}) {msg}")
                .unwrap()
                .progress_chars("#>-")
        );
        pb.set_message("Searching...");
        Some(pb)
    } else {
        None
    };

    let mut bytes_processed = 0u64;
    let mut passwords_tested = 0u64;

    for line in reader.lines() {
        let line = line?;
        let password = line.trim();

        if password.is_empty() {
            continue;
        }

        bytes_processed += line.len() as u64 + 1;
        passwords_tested += 1;

        if let Some(ref pb) = progress_bar {
            pb.set_position(bytes_processed);
            if passwords_tested % 1000 == 0 {
                pb.set_message(format!("Tested {} passwords", passwords_tested));
            }
        }
        let computed_hash = sha1::Sha1::digest(password.as_bytes());

        if computed_hash.as_slice().ct_eq(&config.target_hash).into() {
            if let Some(ref pb) = progress_bar {
                pb.finish_with_message(format!(
                    "Password found after testing {} passwords!",
                    passwords_tested
                ));
            }
            return Ok(Some(password.to_string()));
        }
    }

    if let Some(ref pb) = progress_bar {
        pb.finish_with_message(format!(
            "Completed. Tested {} passwords total.",
            passwords_tested
        ));
    }

    Ok(None)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_args(env::args().collect())?;

    println!("SHA1 Hash Cracker");
    println!("Target hash: {}", hex::encode(&config.target_hash));
    println!("Wordlist: {}", config.wordlist_path);
    println!();

    match crack_hash(&config)? {
        Some(password) => {
            println!("Password found: {}", password);
            println!(
                "Verification: {}",
                hex::encode(sha1::Sha1::digest(password.as_bytes()))
            );
        }
        None => {
            println!("Password not found in wordlist");
            println!(
                "Consider trying a different wordlist or the password may not be in this list."
            );
        }
    }

    Ok(())
}
