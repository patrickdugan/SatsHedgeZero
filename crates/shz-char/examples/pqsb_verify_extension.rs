//! Authority-owned verifier executable, private regtest only. The writer
//! supplies candidate journal bytes, never the verifier policy or trusted node.
#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use serde::Deserialize;
    use serde_json::json;
    use shz_char::{
        Electorate, Hash,
        native::{CookieRpcTransport, NativeCharBackend, parse_hash},
        pqsb_native::{Policy, verify_native_extension},
        pqsb_registry::Head,
    };
    use std::{env, fs::File, io::Read, net::SocketAddr, path::PathBuf, time::Duration};
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        electorate: Electorate, first_ballot: u64, min_confirmations: u64,
        config: Hash, execution_policy: Hash, tariff: Hash,
        rpc: SocketAddr, cookie: PathBuf, domain_preimage_hex: String,
    }
    fn bounded(path: &str, max: usize) -> Result<Vec<u8>,Box<dyn std::error::Error>> {
        let mut bytes = Vec::new();
        File::open(path)?.take((max+1) as u64).read_to_end(&mut bytes)?;
        if bytes.len()>max {return Err("input exceeds bound".into());}
        Ok(bytes)
    }
    let a:Vec<_>=env::args().collect();
    if a.len()!=6 {return Err("usage: pqsb_verify_extension CONFIG OLD NEW OLD_SEQUENCE OLD_DIGEST".into());}
    let c:Config=serde_json::from_slice(&bounded(&a[1],1024*1024)?)?;
    let policy=Policy::new(c.electorate,c.first_ballot,c.min_confirmations,c.config,c.execution_policy,c.tariff)?;
    let rpc=CookieRpcTransport::new(c.rpc,c.cookie,Duration::from_secs(15))?;
    let mut backend=NativeCharBackend::new(rpc,hex::decode(c.domain_preimage_hex)?)?;
    let old=bounded(&a[2],64*1024*1024)?;
    let candidate=bounded(&a[3],64*1024*1024)?;
    let prior=Head{sequence:a[4].parse()?,digest:parse_hash(&a[5])?};
    let head=verify_native_extension(&policy,&mut backend,&old,&candidate,prior)?;
    println!("{}",json!({"sequence":head.sequence,"digest":hex::encode(head.digest)}));
    Ok(())
}
#[cfg(not(unix))]
fn main() { panic!("Unix-only private-regtest verifier"); }
