// wots+ signature scheme, It is hard-coded for digit = 8bit such that len = N+2: 2 is the checksum byte
use super::address::*;

pub const LEN:usize = N+2;
const W:usize = 256; // taking a bytes that implies our max hash-chain is 255

// takes digest of message and populate the digit array
fn get_digits(msg:&[u8;N]) -> [u8;LEN] {
    let mut digits:[u8;LEN] = [0u8;LEN];
    let mut csum:usize=0;
    msg.iter().enumerate().for_each(|(i,d)|{
        digits[i] = *d;
        csum += W-1 - *d as usize;
    });
    digits[N] =( (csum >> 8) & 0xff ) as u8;
    digits[N+1] = (csum & 0xff) as u8;
    digits
}
// Hash-chaining upto start+size
fn chain(s:&[u8;N],public_seed:&[u8;N],_adrs_:&mut ADRS,start:u32, size:u32) ->[u8;N] {
    let mut temp =*s;
    for i in start .. start+size {
        _adrs_.set_hash_address(i);
        temp = chash(public_seed, _adrs_, &temp);
    }
    temp
}
// keyaddress: aka the node index must be filled to ADRS. It indicate the node to sign the message
pub fn gen_publickey(secret_seed:&[u8;N],public_seed:&[u8;N],_adrs_:&ADRS)->[u8;N] 
{
    let mut sk_adrs = _adrs_.clone();
    let mut pk_adrs = _adrs_.clone();
    sk_adrs.set_type_clear(TAG::WOTSPRF);
    sk_adrs.set_key_address(_adrs_.get_key_address());
    let mut pk = Vec::new();
    for i in 0..LEN as u32 {
        sk_adrs.set_chain_address(i);
        let sk = prf(public_seed, secret_seed, &sk_adrs);
        pk_adrs.set_chain_address(i);
        pk.push(chain(&sk,public_seed, &mut pk_adrs,0, (W-1) as u32));
    }
    pk_adrs.set_type_clear(TAG::WOTSPK);
    pk_adrs.set_key_address(_adrs_.get_key_address());
    compress_pk(public_seed, &pk_adrs, &pk)
}

// the ADRS must be set to WOTS_HASH and there should be key_address: index use to sign the message.
pub fn wots_sign(secret_seed:&[u8;N],public_seed:&[u8;N],_adrs_:&ADRS,digest:&[u8;N]) ->Vec<[u8;N]>
{
    let digits = get_digits(digest);
    let mut sk_adrs = _adrs_.clone();
    sk_adrs.set_type_clear(TAG::WOTSPRF);
    sk_adrs.set_key_address(_adrs_.get_key_address());
    let mut _adrs_ = _adrs_.clone();
    let mut sign = Vec::new();
    for (i, d) in digits.iter().enumerate() {
        sk_adrs.set_chain_address(i as u32);
        let sk = prf(public_seed, secret_seed, &sk_adrs);
        _adrs_.set_chain_address(i as u32);
        sign.push(chain(&sk, public_seed, &mut _adrs_, 0, *d as u32));
    }
    sign
}
// ADRS must be set to WOTS_HASH and must have the appropriate index that is used to sign the message
pub fn wots_pkfrom_sig(public_seed:&[u8;N],sig:&Vec<[u8; 32]>,_adrs_:&ADRS, digest:&[u8;N])->[u8;N]
{
    if sig.len() != LEN { return [0u8;N] }
    let digits = get_digits(digest);
    let mut pk_adrs = _adrs_.clone();
    let mut pk = Vec::new(); // sets of pk
    for (i,d) in digits.iter().enumerate() {
        pk_adrs.set_chain_address(i as u32);
        pk.push(chain(&sig[i], public_seed, &mut pk_adrs, *d as u32, (W-1-*d as usize) as u32));
    }
    pk_adrs.set_type_clear(TAG::WOTSPK);
    pk_adrs.set_key_address(_adrs_.get_key_address());
    compress_pk(public_seed, &pk_adrs, &pk) 
}

pub fn _wots_verify(public_key:&[u8;N],public_seed:&[u8;N],sig:&Vec<[u8; 32]>,_adrs_:&ADRS, digest:&[u8;N])->bool 
{
    if sig.len() != LEN {return false;}
    *public_key == wots_pkfrom_sig(public_seed, sig, _adrs_, digest)

}