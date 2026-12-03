use sha2::{Sha256, Digest};
use hex;
mod xmss;
use xmss::address::{ADRS,TAG};
use xmss::xmss::*;

fn main() {

    let secret_seed = Sha256::digest("Anjul").0;
    let public_seed = Sha256::digest("dfkj").0;
    let message = Sha256::digest("Hello").0;

    let mut _adrs_ = ADRS::new();
    let idx = 50;
    _adrs_.set_type_clear(TAG::WOTSHASH);
    _adrs_.set_key_address(idx);
    
   let public_key = xmss_publickey_gen(&secret_seed, &public_seed);
   println!("public key: {}", hex::encode(&public_key));
   for i in 0..16 {
        print!("{i} - ");
        let signature = xmss_sign(&message, &secret_seed, &public_seed,i, &mut _adrs_);
        if xmss_verify(&message, &public_key, &public_seed, signature, i, &mut _adrs_) {
            println!("Valid signature");
        } else {
            println!("Invalid signature");
        }
    }
   
}
