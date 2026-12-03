//It's 32 byte ADRS: consist of public value that indicate the position of the value being computed by the function.
// Data-structure for now before SLH-DSA: managed into word -> 4bytes
// first word layer-address: 0 for now
//three word tree-address: 0 for now
// single word that specify the types, types are WOTS_HASH, WOTS_PK, WOTS_PRF , TREE for now 
//last three word is determined by the types basically key_pairaddress||chain address|| hash address 
// for WOTS prefixes chain and hash address are the indexes from the iteration of wots_key pair and hash-chain
use sha2::{Sha256, Digest};

pub const N:usize = 32;
pub enum TAG {
    WOTSHASH, // it's to be used in wots hash chaining
    WOTSPK, // it's to be used for pk compression
    WOTSPRF, // it's to be used to generate sk from seed 
    TREE // it's to be used for markle-tree
}
#[derive(Clone, Copy)]
pub struct ADRS { // 32 byte public-value 
    pub adrs: [u8;32]
}
impl ADRS {
    pub fn new() -> Self {
        Self { adrs: [0u8,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] }
    }

    pub fn set_type_clear(&mut self, tag: TAG) {
        let type_word:u32 = match tag { //just random 32-bit value
            TAG::WOTSHASH => 0b11111100011001010110011101001101,
            TAG::WOTSPK => 0b01111101100011000101111010011010,
            TAG::WOTSPRF => 0b11010010000100001101100110001110,
            TAG::TREE => 0b00111110001100101100001101011001 
        };
        self.adrs[16..20].copy_from_slice(&type_word.to_be_bytes());
        self.adrs[20..].copy_from_slice(&[0u8;12]);
    }
    pub fn set_key_address(&mut self, idx:u32) {
        self.adrs[20..24].copy_from_slice(&idx.to_be_bytes());
    }
    pub fn get_key_address(&self) -> u32 {
        self.adrs[20..24].iter()
        .fold(0u32, |acc, x|(acc * 256) + *x as u32)
    }
    pub fn set_chain_address(&mut self, id:u32) { //it takes the index of the interation :len1+len2
        self.adrs[24..28].copy_from_slice(&id.to_be_bytes());
    }
    pub fn set_hash_address(&mut self, id:u32) { // index value of hash-chaining
        self.adrs[28..].copy_from_slice(&id.to_be_bytes());
    }
    pub fn set_tree_height(&mut self, h:u32) {
        self.adrs[24..28].copy_from_slice(&h.to_be_bytes());
    }
    pub fn set_tree_index(&mut self, i:u32) {
        self.adrs[28..].copy_from_slice(&i.to_be_bytes());
    }

}

//PRF for generating the key pair for WOTS+
pub fn prf(pk_seed:&[u8;N],sk_seed:&[u8;N],adrs:&ADRS) -> [u8;N] {
    let mut hasher = Sha256::new();
    hasher.update(pk_seed);
    hasher.update(sk_seed);
    hasher.update(adrs.adrs);
    hasher.finalize().into()
}
// internal hash-function used in markle-tree
pub fn mhash(pk_seed:&[u8;N],adrs:&ADRS,left:&[u8;N],right:&[u8;N]) -> [u8;N] {
    let msg = [*left,*right].concat();
    let mut hasher = Sha256::new();
    hasher.update(pk_seed);
    hasher.update(adrs.adrs);
    hasher.update(msg);
    hasher.finalize().into()
}
// hash used in hash-chain
pub fn chash(pk_seed:&[u8;N],adrs:&ADRS,msg:&[u8;N]) -> [u8;N] {
    let mut hasher = Sha256::new();
    hasher.update(pk_seed);
    hasher.update(adrs.adrs);
    hasher.update(msg);
    hasher.finalize().into()
}
// publickey compression function
pub fn compress_pk(pk_seed:&[u8;N],adrs:&ADRS,pk:&[[u8;N]]) -> [u8;N] {
    let mut pk_hash = Sha256::new();
    for i in pk.iter(){
        pk_hash.update(i);
    }
    let mut hasher = Sha256::new();
    hasher.update(pk_seed);
    hasher.update(adrs.adrs);
    hasher.update(pk_hash.finalize());
    hasher.finalize().into()
}