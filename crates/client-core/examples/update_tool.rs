//! Update signing tool: `keygen` prints secret/public hex; `sign <manifest.json>`
//! signs in place with the secret hex read from stdin; `public` reads the secret from stdin.
use std::process::exit;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};
use trihelm_client_core::updater::{UpdateManifest, canonical_manifest_bytes, verify_manifest};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("keygen") => {
            let seed: [u8; 32] = rand_seed();
            let sk = SigningKey::from_bytes(&seed);
            println!("secret_hex={}", hex::encode(seed));
            println!("public_hex={}", hex::encode(sk.verifying_key().to_bytes()));
        }
        Some("sign") => {
            let path = args.get(2).unwrap_or_else(|| {
                eprintln!("usage: update_tool sign <manifest.json>  (secret hex on stdin)");
                exit(2)
            });
            let mut secret = String::new();
            if std::io::stdin().read_line(&mut secret).is_err() || secret.trim().is_empty() {
                eprintln!("secret hex expected on stdin");
                exit(2)
            }
            let bytes = hex::decode(secret.trim()).unwrap_or_else(|_| {
                eprintln!("bad secret hex");
                exit(2)
            });
            let seed: [u8; 32] = bytes.try_into().unwrap_or_else(|_| {
                eprintln!("secret must be 32 bytes");
                exit(2)
            });
            let sk = SigningKey::from_bytes(&seed);
            let mut m: UpdateManifest =
                serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            m.signature = hex::encode(sk.sign(&canonical_manifest_bytes(&m)).to_bytes());
            std::fs::write(path, serde_json::to_string_pretty(&m).unwrap()).unwrap();
            println!("signed {}", m.version);
        }
        Some("sha") => {
            let path = args.get(2).unwrap();
            let data = std::fs::read(path).unwrap();
            println!("{} {}", hex::encode(Sha256::digest(&data)), data.len());
        }
        Some("verify") => {
            let path = args.get(2).unwrap_or_else(|| {
                eprintln!("usage: update_tool verify <manifest.json> <public-hex>");
                exit(2)
            });
            let public = args.get(3).unwrap_or_else(|| {
                eprintln!("missing public hex");
                exit(2)
            });
            let m: UpdateManifest =
                serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
            match verify_manifest(&m, public) {
                Ok(()) => println!("valid {} {}", m.version, m.signature),
                Err(e) => {
                    eprintln!("invalid: {}", e.message());
                    exit(1);
                }
            }
        }
        Some("sign-bytes") => {
            let path = args.get(2).unwrap_or_else(|| {
                eprintln!("usage: update_tool sign-bytes <file> <sig-out>  (secret hex on stdin)");
                exit(2)
            });
            let sig_path = args.get(3).unwrap_or_else(|| {
                eprintln!("usage: update_tool sign-bytes <file> <sig-out>  (secret hex on stdin)");
                exit(2)
            });
            let seed = read_secret();
            let sk = SigningKey::from_bytes(&seed);
            let data = std::fs::read(path).unwrap_or_else(|e| {
                eprintln!("cannot read {path}: {e}");
                exit(1)
            });
            let sig: Signature = sk.sign(&data);
            std::fs::write(sig_path, format!("{}\n", hex::encode(sig.to_bytes()))).unwrap_or_else(
                |e| {
                    eprintln!("cannot write {sig_path}: {e}");
                    exit(1)
                },
            );
            println!(
                "signed bytes {}",
                hex::encode(sk.verifying_key().to_bytes())
            );
        }
        Some("verify-bytes") => {
            let path = args.get(2).unwrap_or_else(|| {
                eprintln!("usage: update_tool verify-bytes <file> <sig-file> <public-hex>");
                exit(2)
            });
            let sig_path = args.get(3).unwrap_or_else(|| {
                eprintln!("usage: update_tool verify-bytes <file> <sig-file> <public-hex>");
                exit(2)
            });
            let public = args.get(4).unwrap_or_else(|| {
                eprintln!("usage: update_tool verify-bytes <file> <sig-file> <public-hex>");
                exit(2)
            });
            let data = std::fs::read(path).unwrap_or_else(|e| {
                eprintln!("cannot read {path}: {e}");
                exit(1)
            });
            let sig_hex = std::fs::read_to_string(sig_path).unwrap_or_else(|e| {
                eprintln!("cannot read {sig_path}: {e}");
                exit(1)
            });
            let sig_bytes = hex::decode(sig_hex.trim()).unwrap_or_else(|_| {
                eprintln!("bad signature hex");
                exit(1)
            });
            let sig = Signature::from_slice(&sig_bytes).unwrap_or_else(|_| {
                eprintln!("bad signature length");
                exit(1)
            });
            let pk_bytes = hex::decode(public.trim()).unwrap_or_else(|_| {
                eprintln!("bad public key hex");
                exit(1)
            });
            let pk_arr: [u8; 32] = pk_bytes.try_into().unwrap_or_else(|_| {
                eprintln!("public key must be 32 bytes");
                exit(1)
            });
            let vk = VerifyingKey::from_bytes(&pk_arr).unwrap_or_else(|_| {
                eprintln!("bad public key");
                exit(1)
            });
            match vk.verify(&data, &sig) {
                Ok(()) => println!("valid signature"),
                Err(_) => {
                    eprintln!("invalid signature");
                    exit(1)
                }
            }
        }
        Some("public") => {
            let mut secret = String::new();
            if std::io::stdin().read_line(&mut secret).is_err() || secret.trim().is_empty() {
                eprintln!("usage: update_tool public  (secret hex on stdin)");
                exit(2)
            }
            let bytes = hex::decode(secret.trim()).unwrap();
            let seed: [u8; 32] = bytes.try_into().unwrap();
            let sk = SigningKey::from_bytes(&seed);
            println!("{}", hex::encode(sk.verifying_key().to_bytes()));
        }
        _ => {
            eprintln!(
                "usage: update_tool keygen | public (secret on stdin) | sign <manifest.json> (secret on stdin) | verify <manifest.json> <public-hex> | sha <file>"
            );
            exit(2);
        }
    }
}

fn read_secret() -> [u8; 32] {
    let mut secret = String::new();
    if std::io::stdin().read_line(&mut secret).is_err() || secret.trim().is_empty() {
        eprintln!("secret hex expected on stdin");
        exit(2)
    }
    let bytes = hex::decode(secret.trim()).unwrap_or_else(|_| {
        eprintln!("bad secret hex");
        exit(2)
    });
    bytes.try_into().unwrap_or_else(|_| {
        eprintln!("secret must be 32 bytes");
        exit(2)
    })
}

fn rand_seed() -> [u8; 32] {
    let mut buf = [0u8; 32];
    getrandom::fill(&mut buf).expect("os rng");
    buf
}
