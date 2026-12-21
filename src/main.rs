use rust_vault::{encrypt_folder, restore_folder};
use std::env;
use std::path::Path;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 5 {
        eprintln!("Penggunaan:");
        eprintln!("  {} encrypt <src_dir> <vault_dir> <passphrase>", args[0]);
        eprintln!("  {} restore <vault_dir> <restore_dir> <passphrase>", args[0]);
        std::process::exit(1);
    }

    let mode = &args[1];
    let p1 = Path::new(&args[2]);
    let p2 = Path::new(&args[3]);
    let pass = &args[4];

    match mode.as_str() {
        "encrypt" => match encrypt_folder(p1, p2, pass) {
            Ok(n) => println!("Berhasil mengenkripsi {} file ke {}", n, p2.display()),
            Err(e) => {
                eprintln!("Gagal enkripsi: {}", e);
                std::process::exit(2);
            }
        },
        "restore" => match restore_folder(p1, p2, pass) {
            Ok(n) => println!("Berhasil merestore {} file ke {}", n, p2.display()),
            Err(e) => {
                eprintln!("Gagal restore: {}", e);
                std::process::exit(2);
            }
        },
        _ => {
            eprintln!("Mode tidak dikenal: {}. Gunakan 'encrypt' atau 'restore'.", mode);
            std::process::exit(1);
        }
    }
}
