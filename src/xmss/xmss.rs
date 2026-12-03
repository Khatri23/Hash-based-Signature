use super::address::*;
use super::wots::{gen_publickey,wots_sign,wots_pkfrom_sig,LEN};
//extended markle signature scheme. It's a markle tree formed from wots+ publickey. the signature comprises
//of WOTS+ signature + authentication path and public-key is the markle root.
const HEIGHT:u32 = 4;

fn xmss_node(secret_seed:&[u8;N],i:u32,height:u32, public_seed:&[u8;N],_adrs_:&mut ADRS) ->[u8;N]
{
    if height == 0 {
        _adrs_.set_type_clear(TAG::WOTSHASH);
        _adrs_.set_key_address(i);
        gen_publickey(secret_seed, public_seed, _adrs_) // wots_public key
    } else {
        let left_node = xmss_node(secret_seed, 2*i, height-1, public_seed, _adrs_);
        let right_node = xmss_node(secret_seed, 2*i +1, height-1, public_seed, _adrs_);
        _adrs_.set_type_clear(TAG::TREE);
        _adrs_.set_tree_height(height);
        _adrs_.set_tree_index(i);
        mhash(public_seed, _adrs_, &left_node,&right_node)
    }
}

pub fn xmss_publickey_gen(secret_seed:&[u8;N], public_seed:&[u8;N])->[u8;N] {
    let mut _adrs_ = ADRS::new();
    xmss_node(secret_seed, 0, HEIGHT, public_seed, &mut _adrs_)
}

// index 0 inculde wots_sign and 1 includes authentication path
pub fn xmss_sign(digest:&[u8;N],secret_seed:&[u8;N], public_seed:&[u8;N],idx:u32,_adrs_:&mut ADRS)->Vec<Vec<[u8; 32]>>
{
    let mut  auth = Vec::new();
    for h in 0..HEIGHT {
        let k = (idx >> h) ^ 1; //node to include in authentication path
        auth.push(xmss_node(secret_seed, k, h, public_seed, _adrs_));
    }
    _adrs_.set_type_clear(TAG::WOTSHASH);
    _adrs_.set_key_address(idx);
    let sig = wots_sign(secret_seed, public_seed, _adrs_, digest);
    vec![sig,auth]
}

pub fn xmss_verify(digest:&[u8;N],public_key:&[u8;N] ,public_seed:&[u8;N],sig: Vec<Vec<[u8;N]>>,
    idx:u32,_adrs_:&mut ADRS) -> bool {
    if sig[0].len() != LEN || sig[1].len() != HEIGHT as usize {
        return false;
    }
    _adrs_.set_type_clear(TAG::WOTSHASH);
    _adrs_.set_key_address(idx);
    let mut node = wots_pkfrom_sig(public_seed, &sig[0], _adrs_, digest);
    _adrs_.set_type_clear(TAG::TREE);
    _adrs_.set_tree_index(idx);
    let mut index = idx;
    for h in 0..HEIGHT {
        _adrs_.set_tree_height(h + 1);
        _adrs_.set_tree_index(index >> 1);
        node = if index & 1 == 0 {
            mhash(public_seed, _adrs_, &node, &sig[1][h as usize])
        } else {
            mhash(public_seed, _adrs_, &sig[1][h as usize], &node)
        };
        index >>= 1;
    }
    *public_key == node
}