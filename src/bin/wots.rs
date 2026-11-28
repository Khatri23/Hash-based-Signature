use sha2::{Sha256,Digest};
use hex;
use rand::RngExt;
const N:usize = 32;// security parameter 256 bit

//WOTS signature scheme taking digit as 8-bit: [0-256); l1=32 and l2= 2
const BITS:usize = 8;
const W:usize = 1 << BITS;

fn gen_len2(len1:&usize)->usize {
    let max_checksum = len1 * (W-1);
    let mut len2 = 1usize;
    let mut capacity = W;
    while capacity <= max_checksum {
        len2+=1;
        capacity *= W;
    }
    len2
}


fn gen_random()->[u8;N] {
    let mut rand = [0u8;N];
    rand::rng().fill(&mut rand);
    rand
}
fn hash_chain(value:&[u8],size:usize)->[u8;N] {
    let mut temp = [0u8;32];
    temp.copy_from_slice(value);
    for _ in 0..size {
        temp = Sha256::digest(&temp).into();
    }
    temp
}

//size of a secret key is len*N bytes and public key is the Hash chain H(x) ^ W-1
fn gen_wots_keypairs(len:&usize) -> (Vec<[u8;32]>,Vec<[u8;32]>) {
    let keys = (0..*len).map(|_|{
        let sk = gen_random();
        let pk = hash_chain(&sk, W-1);
        (sk,pk)
    }).collect::<(Vec<[u8;32]>,Vec<[u8;32]>)>();
    keys
}
fn digits(msg:&[u8],len2:&usize)->Vec<u8> {
    //computes the digit+checksum.
    let mut result = msg.to_owned();
    let csum = result.iter().fold(0usize,|acc,d|{
        acc+ W-1 - *d as usize
    });
    for i in (0..*len2).rev() {
        let byte =( ( csum >> (BITS * i) ) & (W-1) ) as u8;
        result.push(byte);
    }
    result
}

fn wots_signature(msg:&str,len2:&usize,sk:&[[u8;N]]) -> Vec<[u8;N]> {
    let msg = Sha256::digest(msg);
    let digit = digits(&msg, len2);
    if sk.len() != digit.len() {
        return Vec::new();
    }
    digit.iter().zip(sk.iter()).map(|(d,sk)|{
        hash_chain(sk, *d as usize)
    }).collect()
}

fn wots_verify(sign:&[[u8;N]], pk:&[[u8;N]],msg:&str,len2:&usize) -> bool {
    let msg = Sha256::digest(msg);
    let digit = digits(&msg, len2);
    if sign.len() != digit.len() || pk.len() != digit.len() {
        return false;
    }
    for ((d,s),pk) in digit.iter().zip(sign.iter()).zip(pk.iter()) {
        let remain = hash_chain(s, W-1-*d as usize);
        if remain != *pk {
            return false;
        }
    }
    true
}

fn main() {
    let len1:usize= (8*N) / BITS;
    let len2 = gen_len2(&len1);
    let len = len1+len2;

    let (sk,pk) = gen_wots_keypairs(&len);
    println!("Size of sk and public-key: {} bytes",sk.len()*N);
    sk.iter().zip(pk.iter()).for_each(|(sk,pk)|{
        println!("{} -> {}",hex::encode(sk), hex::encode(pk));
    });
    let msg = "Hello";
    let sign = wots_signature(msg, &len2, &sk);
    if wots_verify(&sign, &pk, msg, &len2) {
        println!("Signature is valid");
    } else {
        println!("Signature is invalid");
    }
}