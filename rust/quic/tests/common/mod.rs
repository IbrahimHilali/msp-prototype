//! Disposable OpenSSL certificate fixture shared by QUIC integration tests.
#![allow(dead_code)]
use std::{fs, path::PathBuf, process::Command};
use sha2::{Digest, Sha256};

pub struct Fixture { pub root: PathBuf }
impl Fixture {
    pub fn new() -> Self {
        let root = std::env::temp_dir().join(format!("mpcc-quic-replay-{}-{}",
            std::process::id(), std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        fs::create_dir_all(&root).unwrap();
        let this = Self { root };
        this.run(&["req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=ca","-keyout","ca.key","-out","ca.pem"]);
        for name in ["server","client","outsider"] {
            this.run(&["req","-newkey","rsa:2048","-nodes",
                "-subj",&format!("/CN={name}"),"-keyout",&format!("{name}.key"),
                "-out",&format!("{name}.csr")]);
            fs::write(this.p(&format!("{name}.ext")),
                if name == "server" { "subjectAltName=DNS:localhost\n" }
                else { "extendedKeyUsage=clientAuth\n" }).unwrap();
            this.run(&["x509","-req","-in",&format!("{name}.csr"),"-CA","ca.pem",
                "-CAkey","ca.key","-CAcreateserial","-days","1",
                "-out",&format!("{name}.pem"),"-extfile",&format!("{name}.ext")]);
        }
        this
    }
    pub fn p(&self, name: &str) -> PathBuf { self.root.join(name) }
    pub fn run(&self, args: &[&str]) {
        let result = Command::new("openssl").args(args).current_dir(&self.root).output().unwrap();
        assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    }
    pub fn fingerprint(&self, name: &str) -> String {
        let result = Command::new("openssl").args(["x509","-in",name,"-outform","DER"])
            .current_dir(&self.root).output().unwrap();
        assert!(result.status.success());
        format!("{:x}", Sha256::digest(result.stdout))
    }
}
impl Drop for Fixture { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.root); } }

impl Fixture {
    /// A second, untrusted CA and a client certificate it signed.
    pub fn add_rogue_client(&self) {
        self.run(&["req","-x509","-newkey","rsa:2048","-nodes","-days","1",
            "-subj","/CN=rogue","-keyout","rogue.key","-out","rogue.pem"]);
        self.run(&["req","-newkey","rsa:2048","-nodes","-subj","/CN=client",
            "-keyout","rogueclient.key","-out","rogueclient.csr"]);
        fs::write(self.p("rogueclient.ext"), "extendedKeyUsage=clientAuth\n").unwrap();
        self.run(&["x509","-req","-in","rogueclient.csr","-CA","rogue.pem","-CAkey","rogue.key",
            "-CAcreateserial","-days","1","-out","rogueclient.pem","-extfile","rogueclient.ext"]);
    }
}
