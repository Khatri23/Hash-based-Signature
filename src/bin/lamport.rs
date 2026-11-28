use sha2::{Digest, Sha256};
use rand::RngExt;
const N:usize =32; // 256 bit of hash value

fn gen_random()->[u8;32] {
    let mut rand = [0u8;N];
    rand::rng().fill(&mut rand);
    rand
}

//generates 2N random string: secret key is 256 *2 random string in array where publickey is the hash value
fn lamport_keygen()->(Vec<[[u8;32];2]>, Vec<[[u8;32];2]>) {
    let sk = (0..N*8).map(|_|{
        [gen_random(),gen_random()]
    }).collect::<Vec<[[u8;32];2]>>();
    let pk = sk.iter().map(|s|{
        [Sha256::digest(&s[0]).into(), Sha256::digest(&s[1]).into()]
    }).collect::<Vec<[[u8;32];2]>>();
    (sk,pk)
}

fn lamport_sign(msg_digest: &[u8], sk: &Vec<[[u8;32];2]>) -> Vec<[u8;32]> {
    let mut signature = Vec::new();
    let mut index =0usize;
    for &b in msg_digest.iter() {
        for i in 0..8u8 {
            let selector = (b >> (7-i)) & 1; // bit extraction
            signature.push(sk[index][selector as usize].clone());
            index+=1;
        }
    }
    signature
}

fn lamport_verify(msg_digest: &[u8], pk:&Vec<[[u8;32];2]>,sign:Vec<[u8;32]>) -> bool {
    let mut index = 0usize; 
    for &b in msg_digest.iter() {
        for i in 0..8u8 {
            let selector = (b >> (7-i)) & 1;
            let hash:[u8;32] = Sha256::digest(&sign[index]).into();
            if hash != pk[index][selector as usize] { return false;}
            index+=1;
        }
    }
    true
}
fn main() {
    let (sk,pk) = lamport_keygen();
    println!("size of keys = {} bytes",sk.len()*2*N);
    let message_digest = Sha256::digest("hello");
    let signature = lamport_sign(&message_digest, &sk);
    if lamport_verify(&message_digest, &pk, signature) {
        println!("valid");
    }else {
        println!("invalid");
    }
}