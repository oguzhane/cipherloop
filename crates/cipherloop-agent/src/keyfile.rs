//! `keys.json` encodings, including age wrapping (for example to a YubiKey through
//! `age-plugin-yubikey`).
//!
//! Layers, outermost first:
//! - `cipherloop-age-v1` envelope: age ciphertext plus the non-secret YubiKey identity stubs.
//! - inner kind byte: [`INNER_PLAIN`] identity payload, or [`INNER_PASSPHRASE`] passphrase-sealed
//!   identity payload.
//! - [`SealedFile`]: Argon2id + AES-256-GCM under the passphrase.
//! - identity payload: a fixed binary layout, built and parsed in zeroized buffers without the
//!   intermediate copies that JSON and base64 would leave behind.
//!
//! Legacy files (plain `Identity` JSON, or a `SealedFile` holding it) still load.

use std::{
    fs,
    io::{BufRead, Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};

use age::{plugin, secrecy::SecretString};
use anyhow::{Context, Result, anyhow, bail, ensure};
use cipherloop_core::{
    crypto::UMBRAL_SEED_LEN,
    encoding::b64,
    sealed::{self, KdfParams, SealedFile},
    valid_name,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::Identity;

pub const AGE_FORMAT: &str = "cipherloop-age-v1";
const PAYLOAD_MAGIC: &[u8; 4] = b"CLK1";
const ED_SEED_LEN: usize = 32;
const INNER_PLAIN: u8 = 1;
const INNER_PASSPHRASE: u8 = 2;
/// How often one run answers a plugin's PIN request from `CIPHERLOOP_AGENT_PIN`. A plugin asks
/// again after a malformed PIN, so an unbounded answer could loop forever.
const MAX_PIN_ANSWERS: u32 = 4;

/// Secrets and settings for reading or writing `keys.json`.
pub struct KeyOptions {
    /// Passphrase layer (`CIPHERLOOP_AGENT_PASSPHRASE`).
    pub passphrase: Option<Zeroizing<Vec<u8>>>,
    /// Extra age identity files that can unlock the keys (`CIPHERLOOP_AGENT_AGE_IDENTITY`), for
    /// example a backup key. Secret identities are only ever read from here, never stored.
    pub age_identity_files: Vec<PathBuf>,
    /// PIN given to age plugins when they ask for one (`CIPHERLOOP_AGENT_PIN`).
    pub pin: Option<Zeroizing<String>>,
    /// Whether prompts may use the terminal.
    pub interactive: bool,
    /// Cost of a new passphrase layer.
    pub kdf: KdfParams,
}

impl Default for KeyOptions {
    fn default() -> Self {
        KeyOptions {
            passphrase: None,
            age_identity_files: Vec::new(),
            pin: None,
            interactive: false,
            kdf: KdfParams::STRONG,
        }
    }
}

/// age recipients that protect `keys.json`.
#[derive(Clone, Debug, Default)]
pub struct AgeWrap {
    /// Identity files, for example from `age-plugin-yubikey --identity`. The keys are encrypted
    /// to their recipients; YubiKey stubs are stored in `keys.json`, other identities never are.
    pub identity_files: Vec<PathBuf>,
    /// Additional recipients, for example a backup YubiKey kept elsewhere.
    pub recipients: Vec<String>,
}

impl AgeWrap {
    pub fn is_empty(&self) -> bool {
        self.identity_files.is_empty() && self.recipients.is_empty()
    }
}

#[derive(Serialize, Deserialize)]
struct AgeKeyFile {
    format: String,
    /// Non-secret YubiKey identity stubs (`AGE-PLUGIN-YUBIKEY-…`) that can unlock the file.
    identities: Vec<String>,
    #[serde(with = "b64")]
    ciphertext: Vec<u8>,
}

/// A decoded `keys.json` and the layers it had.
pub(crate) struct Decoded {
    pub identity: Identity,
    /// KDF cost of the passphrase layer, if there is one.
    pub passphrase_kdf: Option<KdfParams>,
    pub age: bool,
}

// ---------- identity payload ----------

fn payload_len(identity: &Identity) -> usize {
    PAYLOAD_MAGIC.len() + 1 + identity.id.len() + ED_SEED_LEN + UMBRAL_SEED_LEN
}

/// Appends `"CLK1" || id_len:u8 || id || ed_seed || umbral_seed`. Callers reserve
/// [`payload_len`] first, so the buffer never reallocates and leaves no stale copies.
fn write_payload(out: &mut Vec<u8>, identity: &Identity) {
    debug_assert!(out.capacity() - out.len() >= payload_len(identity));
    out.extend_from_slice(PAYLOAD_MAGIC);
    out.push(identity.id.len() as u8);
    out.extend_from_slice(identity.id.as_bytes());
    out.extend_from_slice(&identity.ed_seed);
    out.extend_from_slice(&identity.umbral_seed);
}

fn payload(identity: &Identity) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(payload_len(identity)));
    write_payload(&mut out, identity);
    out
}

fn decode_payload(bytes: &[u8]) -> Result<Identity> {
    let malformed = || anyhow!("malformed key payload");
    let rest = bytes.strip_prefix(PAYLOAD_MAGIC).ok_or_else(malformed)?;
    let (&len, rest) = rest.split_first().ok_or_else(malformed)?;
    let len = len as usize;
    ensure!(
        rest.len() == len + ED_SEED_LEN + UMBRAL_SEED_LEN,
        malformed()
    );
    let (id, seeds) = rest.split_at(len);
    let id = std::str::from_utf8(id).map_err(|_| malformed())?;
    ensure!(valid_name(id), malformed());
    let mut identity = Identity {
        id: id.to_owned(),
        ed_seed: [0; ED_SEED_LEN],
        umbral_seed: [0; UMBRAL_SEED_LEN],
    };
    identity.ed_seed.copy_from_slice(&seeds[..ED_SEED_LEN]);
    identity.umbral_seed.copy_from_slice(&seeds[ED_SEED_LEN..]);
    Ok(identity)
}

fn seal_payload(identity: &Identity, pass: &[u8], kdf: KdfParams) -> Result<SealedFile> {
    Ok(sealed::seal(pass, &payload(identity), kdf)?)
}

fn open_sealed(sealed: &SealedFile, opts: &KeyOptions) -> Result<Identity> {
    let pass = opts
        .passphrase
        .as_deref()
        .map(Vec::as_slice)
        .ok_or_else(|| anyhow!("keys are encrypted: set CIPHERLOOP_AGENT_PASSPHRASE"))?;
    let plain = sealed::open(pass, sealed)?;
    if plain.starts_with(PAYLOAD_MAGIC) {
        decode_payload(&plain)
    } else {
        Ok(serde_json::from_slice(&plain)?)
    }
}

// ---------- keys.json ----------

/// Encodes `keys.json`. With `wrap`, the identity only ever exists in zeroized memory: it is
/// encrypted to the age recipients in memory, and only ciphertext is returned.
///
/// Before returning, the result is decrypted once with the available identities (the lockout
/// guard), so a file that nothing here can open is never written.
pub(crate) fn encode(
    identity: &Identity,
    pass: Option<(&[u8], KdfParams)>,
    wrap: Option<&AgeWrap>,
    opts: &KeyOptions,
) -> Result<Vec<u8>> {
    let Some(wrap) = wrap.filter(|w| !w.is_empty()) else {
        return Ok(match pass {
            Some((p, kdf)) => serde_json::to_vec_pretty(&seal_payload(identity, p, kdf)?)?,
            // No protection was asked for: the file is plaintext by design.
            None => serde_json::to_vec(identity)?,
        });
    };
    let inner = match pass {
        Some((p, kdf)) => {
            let sealed = serde_json::to_vec(&seal_payload(identity, p, kdf)?)?;
            let mut v = Zeroizing::new(Vec::with_capacity(1 + sealed.len()));
            v.push(INNER_PASSPHRASE);
            v.extend_from_slice(&sealed);
            v
        }
        None => {
            let mut v = Zeroizing::new(Vec::with_capacity(1 + payload_len(identity)));
            v.push(INNER_PLAIN);
            write_payload(&mut v, identity);
            v
        }
    };
    let prompts = Prompts::new(opts);
    let (ciphertext, identities) = age_encrypt(&inner, wrap, &prompts)?;

    let unlock: Vec<PathBuf> = wrap
        .identity_files
        .iter()
        .chain(&opts.age_identity_files)
        .cloned()
        .collect();
    let check = age_decrypt(&ciphertext, &identities, &unlock, &prompts).context(
        "the new keys file could not be unlocked with the identities at hand, so nothing was \
         written (pass --age-identity for at least one of the recipients)",
    )?;
    ensure!(
        ct_eq(&check, &inner),
        "the new keys file decrypted to different content; nothing was written"
    );

    Ok(serde_json::to_vec_pretty(&AgeKeyFile {
        format: AGE_FORMAT.into(),
        identities,
        ciphertext,
    })?)
}

/// Decodes `keys.json`, unlocking every layer it has.
pub(crate) fn decode(raw: &[u8], opts: &KeyOptions) -> Result<Decoded> {
    #[derive(Deserialize)]
    struct Probe {
        #[serde(default)]
        format: Option<String>,
    }
    let probe: Probe = serde_json::from_slice(raw).context("keys file is not valid JSON")?;
    match probe.format.as_deref() {
        Some(AGE_FORMAT) => {
            let f: AgeKeyFile = serde_json::from_slice(raw)?;
            let inner = age_decrypt(
                &f.ciphertext,
                &f.identities,
                &opts.age_identity_files,
                &Prompts::new(opts),
            )?;
            match inner.split_first() {
                Some((&INNER_PLAIN, body)) => Ok(Decoded {
                    identity: decode_payload(body)?,
                    passphrase_kdf: None,
                    age: true,
                }),
                Some((&INNER_PASSPHRASE, body)) => {
                    let sealed: SealedFile = serde_json::from_slice(body)?;
                    Ok(Decoded {
                        identity: open_sealed(&sealed, opts)?,
                        passphrase_kdf: Some(sealed.kdf),
                        age: true,
                    })
                }
                _ => bail!("unknown key layer in {AGE_FORMAT} file"),
            }
        }
        Some(_) => {
            let sealed: SealedFile = serde_json::from_slice(raw)?;
            Ok(Decoded {
                identity: open_sealed(&sealed, opts)?,
                passphrase_kdf: Some(sealed.kdf),
                age: false,
            })
        }
        None => Ok(Decoded {
            identity: serde_json::from_slice(raw)?,
            passphrase_kdf: None,
            age: false,
        }),
    }
}

// ---------- age ----------

fn age_encrypt(plain: &[u8], wrap: &AgeWrap, prompts: &Prompts) -> Result<(Vec<u8>, Vec<String>)> {
    let mut recipients: Vec<Box<dyn age::Recipient + Send>> = Vec::new();
    let mut stubs = Vec::new();
    for path in &wrap.identity_files {
        let text = read_secret_file(path)?;
        stubs.extend(storable_stubs(&text));
        if has_unstorable_plugin_identity(&text) {
            eprintln!(
                "note: plugin identities in {} other than YubiKey stubs are not stored in \
                 keys.json; to unlock with them, set CIPHERLOOP_AGENT_AGE_IDENTITY to that file",
                path.display()
            );
        }
        let file = age::IdentityFile::from_buffer(text.as_bytes())
            .with_context(|| format!("{} is not an age identity file", path.display()))?
            .with_callbacks(prompts.clone());
        let found = file
            .to_recipients()
            .map_err(|e| anyhow!("{}: {e}", path.display()))?;
        ensure!(
            !found.is_empty(),
            "{} holds no age identity",
            path.display()
        );
        recipients.extend(found);
    }

    let mut plugin_recipients = Vec::new();
    for r in &wrap.recipients {
        match parse_native_recipient(r) {
            Some(native) => recipients.push(native),
            None => plugin_recipients.push(
                r.parse::<plugin::Recipient>()
                    .map_err(|e| anyhow!("invalid age recipient {r:?}: {e}"))?,
            ),
        }
    }
    let mut plugins: Vec<&str> = plugin_recipients.iter().map(|r| r.plugin()).collect();
    plugins.sort_unstable();
    plugins.dedup();
    for name in plugins {
        let p = plugin::RecipientPluginV1::new(name, &plugin_recipients, &[], prompts.clone())
            .map_err(|e| anyhow!("{e} (is age-plugin-{name} on PATH?)"))?;
        recipients.push(Box::new(p));
    }

    let encryptor = age::Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref() as _))
        .map_err(|e| anyhow!("age encryption failed: {e}"))?;
    let mut out = Vec::new();
    let mut w = encryptor.wrap_output(&mut out)?;
    w.write_all(plain)?;
    w.finish()?;
    stubs.sort_unstable();
    stubs.dedup();
    Ok((out, stubs))
}

fn age_decrypt(
    ciphertext: &[u8],
    stubs: &[String],
    files: &[PathBuf],
    prompts: &Prompts,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut identities: Vec<Box<dyn age::Identity + Send + Sync>> = Vec::new();
    let mut problems = Vec::new();
    // Identities given explicitly come first, so a backup is used without first waiting on a
    // stored YubiKey that may be absent. Stubs already stored are skipped here.
    for path in files {
        match read_secret_file(path)
            .and_then(|t| identities_from(without_lines(&t, stubs).as_bytes(), prompts))
        {
            Ok(ids) => identities.extend(ids),
            Err(e) => problems.push(format!("{}: {e}", path.display())),
        }
    }
    if !stubs.is_empty() {
        match identities_from(stubs.join("\n").as_bytes(), prompts) {
            Ok(ids) => identities.extend(ids),
            Err(e) => problems.push(format!("stored plugin identities: {e}")),
        }
    }
    if identities.is_empty() {
        let detail = if problems.is_empty() {
            String::new()
        } else {
            format!(" ({})", problems.join("; "))
        };
        bail!(
            "no age identity available to unlock the keys{detail}: install the plugin named in \
             keys.json (for example age-plugin-yubikey) or set CIPHERLOOP_AGENT_AGE_IDENTITY"
        );
    }
    unlock_with(ciphertext, &identities)
}

/// Tries each identity on its own. age stops at the first identity that reports an error, so
/// an absent YubiKey would otherwise hide a backup that works.
fn unlock_with(
    ciphertext: &[u8],
    identities: &[Box<dyn age::Identity + Send + Sync>],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut errors = Vec::new();
    for identity in identities {
        let decryptor = age::Decryptor::new(ciphertext)
            .map_err(|e| anyhow!("keys file is not valid age: {e}"))?;
        match decryptor.decrypt(std::iter::once(identity.as_ref() as _)) {
            Ok(mut reader) => {
                // Plaintext is shorter than the ciphertext, so this never reallocates.
                let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
                reader.read_to_end(&mut out)?;
                return Ok(out);
            }
            Err(age::DecryptError::NoMatchingKeys) => {}
            Err(e) => errors.push(e.to_string()),
        }
    }
    let detail = if errors.is_empty() {
        "no identity matches".to_owned()
    } else {
        errors.join("; ")
    };
    bail!(
        "could not unlock the keys ({detail}): insert the YubiKey and check its PIN \
         (CIPHERLOOP_AGENT_PIN), or set CIPHERLOOP_AGENT_AGE_IDENTITY"
    )
}

/// `text` without the lines listed in `drop`.
fn without_lines(text: &str, drop: &[String]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    for line in text.lines().filter(|l| !drop.iter().any(|d| d == l.trim())) {
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn identities_from(
    text: &[u8],
    prompts: &Prompts,
) -> Result<Vec<Box<dyn age::Identity + Send + Sync>>> {
    age::IdentityFile::from_buffer(text)?
        .with_callbacks(prompts.clone())
        .into_identities()
        .map_err(|e| anyhow!("{e}"))
}

#[allow(deprecated)] // Classic X25519 and tag recipients are still valid choices here.
fn parse_native_recipient(s: &str) -> Option<Box<dyn age::Recipient + Send>> {
    if let Ok(r) = s.parse::<age::pq::Recipient>() {
        return Some(Box::new(r));
    }
    if let Ok(r) = s.parse::<age::tagpq::Recipient>() {
        return Some(Box::new(r));
    }
    if let Ok(r) = s.parse::<age::tag::Recipient>() {
        return Some(Box::new(r));
    }
    if let Ok(r) = s.parse::<age::x25519::Recipient>() {
        return Some(Box::new(r));
    }
    None
}

/// Plugins whose identities are only handles to a key held in hardware (for a YubiKey: serial,
/// slot and a tag), so storing them reveals nothing. Other plugins may put the secret key
/// itself in the identity, so their identities are never stored.
const STORABLE_STUB_PREFIXES: &[&str] = &["AGE-PLUGIN-YUBIKEY-1"];

/// The identities of an identity file that are safe to store in `keys.json`.
fn storable_stubs(text: &str) -> impl Iterator<Item = String> + '_ {
    text.lines()
        .map(str::trim)
        .filter(|l| STORABLE_STUB_PREFIXES.iter().any(|p| l.starts_with(p)))
        .map(str::to_owned)
}

fn has_unstorable_plugin_identity(text: &str) -> bool {
    text.lines().map(str::trim).any(|l| {
        l.starts_with("AGE-PLUGIN-") && !STORABLE_STUB_PREFIXES.iter().any(|p| l.starts_with(p))
    })
}

fn read_secret_file(path: &Path) -> Result<Zeroizing<String>> {
    let mut f = fs::File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
    let len = f.metadata()?.len() as usize;
    let mut text = Zeroizing::new(String::with_capacity(len + 1));
    f.read_to_string(&mut text)
        .with_context(|| format!("cannot read {}", path.display()))?;
    Ok(text)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

// ---------- prompts ----------

/// Answers age plugins: messages go to stderr; the PIN comes from `CIPHERLOOP_AGENT_PIN` or the
/// terminal. Prompts use the terminal device, never stdin, which may carry `put` data.
#[derive(Clone)]
struct Prompts {
    pin: Option<Arc<Zeroizing<String>>>,
    pin_answers: Arc<AtomicU32>,
    interactive: bool,
}

impl Prompts {
    fn new(opts: &KeyOptions) -> Self {
        Prompts {
            pin: opts.pin.clone().map(Arc::new),
            pin_answers: Arc::new(AtomicU32::new(0)),
            interactive: opts.interactive,
        }
    }
}

impl age::Callbacks for Prompts {
    fn display_message(&self, message: &str) {
        eprintln!("{message}");
    }

    fn confirm(&self, message: &str, yes_string: &str, no_string: Option<&str>) -> Option<bool> {
        if !self.interactive {
            return None;
        }
        let prompt = match no_string {
            Some(no) => format!("{message}\n  [y] {yes_string}\n  [n] {no}\n> "),
            None => format!("{message}\n  [press Enter] {yes_string}\n> "),
        };
        let answer = read_tty_line(&prompt)?;
        Some(no_string.is_none() || !answer.trim().to_ascii_lowercase().starts_with('n'))
    }

    fn request_public_string(&self, description: &str) -> Option<String> {
        if !self.interactive {
            return None;
        }
        read_tty_line(&format!("{description}: "))
    }

    fn request_passphrase(&self, description: &str) -> Option<SecretString> {
        if let Some(pin) = &self.pin {
            if self.pin_answers.fetch_add(1, Ordering::SeqCst) < MAX_PIN_ANSWERS {
                return Some(SecretString::from(pin.as_str().to_owned()));
            }
            return None;
        }
        if !self.interactive {
            return None;
        }
        rpassword::prompt_password(format!("{description}: "))
            .ok()
            .map(SecretString::from)
    }
}

/// Whether a terminal is available for prompts.
pub fn terminal_available() -> bool {
    #[cfg(unix)]
    {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .is_ok()
    }
    #[cfg(not(unix))]
    {
        use std::io::IsTerminal;
        std::io::stdin().is_terminal()
    }
}

fn read_tty_line(prompt: &str) -> Option<String> {
    let mut line = String::new();
    #[cfg(unix)]
    {
        let tty = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .ok()?;
        (&tty).write_all(prompt.as_bytes()).ok()?;
        std::io::BufReader::new(&tty).read_line(&mut line).ok()?;
    }
    #[cfg(not(unix))]
    {
        eprint!("{prompt}");
        std::io::stdin().lock().read_line(&mut line).ok()?;
    }
    Some(line.trim_end_matches(['\r', '\n']).to_owned())
}

#[cfg(test)]
mod tests {
    use age::secrecy::ExposeSecret;
    use cipherloop_core::encoding::b64_encode;

    use super::*;
    use crate::{Agent, Protected, protect_keys};

    /// A post-quantum native age identity written to `dir/name`; returns its recipient.
    fn age_identity(dir: &Path, name: &str) -> (PathBuf, String) {
        let id = age::pq::Identity::generate();
        let path = dir.join(name);
        fs::write(&path, format!("{}\n", id.to_string().expose_secret())).unwrap();
        (path, id.to_public().to_string())
    }

    fn opts(files: &[&PathBuf], pass: Option<&str>) -> KeyOptions {
        KeyOptions {
            passphrase: pass.map(|p| Zeroizing::new(p.as_bytes().to_vec())),
            age_identity_files: files.iter().map(|f| (*f).clone()).collect(),
            kdf: KdfParams::TEST,
            ..Default::default()
        }
    }

    fn wrap_files(files: &[&PathBuf]) -> AgeWrap {
        AgeWrap {
            identity_files: files.iter().map(|f| (*f).clone()).collect(),
            recipients: vec![],
        }
    }

    fn init(home: &Path, keys: &KeyOptions, wrap: Option<&AgeWrap>) -> Agent {
        Agent::init(home, "m1", "http://server", [7; 32], keys, wrap, false).unwrap()
    }

    fn fingerprint(a: &Agent) -> String {
        a.identity().enroll_request().fingerprint()
    }

    fn keys_json(home: &Path) -> serde_json::Value {
        serde_json::from_slice(&fs::read(home.join("keys.json")).unwrap()).unwrap()
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn payload_roundtrips_and_rejects_malformed_input() {
        let id = Identity::generate("m1").unwrap();
        let p = payload(&id);
        assert_eq!(p.len(), payload_len(&id));
        let back = decode_payload(&p).unwrap();
        assert_eq!(
            (back.id.as_str(), back.ed_seed, back.umbral_seed),
            ("m1", id.ed_seed, id.umbral_seed)
        );

        assert!(decode_payload(&p[..p.len() - 1]).is_err(), "truncated");
        assert!(
            decode_payload(&[p.as_slice(), b"x"].concat()).is_err(),
            "trailing bytes"
        );
        assert!(decode_payload(&p[1..]).is_err(), "no magic");
        let mut bad_id = p.to_vec();
        bad_id[5] = b'M';
        assert!(decode_payload(&bad_id).is_err(), "invalid machine id");
    }

    #[test]
    fn age_init_writes_only_ciphertext_and_needs_an_identity_to_load() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (key, _) = age_identity(dir.path(), "key.txt");
        let agent = init(&home, &opts(&[], None), Some(&wrap_files(&[&key])));
        let id = agent.identity();

        let f = keys_json(&home);
        assert_eq!(f["format"], AGE_FORMAT);
        assert_eq!(
            f["identities"],
            serde_json::json!([]),
            "secret identities are never stored"
        );
        for entry in fs::read_dir(&home).unwrap() {
            let bytes = fs::read(entry.unwrap().path()).unwrap();
            for seed in [&id.ed_seed[..], &id.umbral_seed[..]] {
                assert!(!contains(&bytes, seed), "raw seed on disk");
                assert!(
                    !contains(&bytes, b64_encode(seed).as_bytes()),
                    "base64 seed on disk"
                );
                assert!(
                    !contains(&bytes, hex::encode(seed).as_bytes()),
                    "hex seed on disk"
                );
            }
        }

        let e = Agent::load(&home, &opts(&[], None))
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("no age identity available"), "{e}");

        // Positive control: the scan does find the seeds in an unprotected home.
        let plain = dir.path().join("plain");
        let plain_id = init(&plain, &opts(&[], None), None).identity().clone();
        let plain_file = fs::read(plain.join("keys.json")).unwrap();
        assert!(contains(
            &plain_file,
            b64_encode(&plain_id.ed_seed).as_bytes()
        ));
        let (other, _) = age_identity(dir.path(), "other.txt");
        let e = Agent::load(&home, &opts(&[&other], None))
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("could not unlock the keys"), "{e}");
        let loaded = Agent::load(&home, &opts(&[&key], None)).unwrap();
        assert_eq!(fingerprint(&loaded), fingerprint(&agent));
    }

    #[test]
    fn age_and_passphrase_are_both_required() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (key, _) = age_identity(dir.path(), "key.txt");
        let agent = init(&home, &opts(&[], Some("pw")), Some(&wrap_files(&[&key])));

        let e = Agent::load(&home, &opts(&[], Some("pw")))
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("no age identity"), "{e}");
        let e = Agent::load(&home, &opts(&[&key], None))
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("set CIPHERLOOP_AGENT_PASSPHRASE"), "{e}");
        assert!(Agent::load(&home, &opts(&[&key], Some("wrong"))).is_err());
        let loaded = Agent::load(&home, &opts(&[&key], Some("pw"))).unwrap();
        assert_eq!(fingerprint(&loaded), fingerprint(&agent));
    }

    #[test]
    fn any_recipient_unlocks_including_a_backup_given_only_as_a_recipient() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let (main, _) = age_identity(dir.path(), "main.txt");
        let (backup, backup_recipient) = age_identity(dir.path(), "backup.txt");
        let wrap = AgeWrap {
            identity_files: vec![main.clone()],
            recipients: vec![backup_recipient],
        };
        let agent = init(&home, &opts(&[], None), Some(&wrap));
        for key in [&main, &backup] {
            let loaded = Agent::load(&home, &opts(&[key], None)).unwrap();
            assert_eq!(fingerprint(&loaded), fingerprint(&agent));
        }
    }

    #[test]
    fn protect_wraps_existing_keys_and_keeps_the_identity_and_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let (key, _) = age_identity(dir.path(), "key.txt");

        let plain = dir.path().join("plain");
        let agent = init(&plain, &opts(&[], None), None);
        let Protected {
            passphrase_kept,
            was_plaintext,
        } = protect_keys(&plain, &opts(&[], None), &wrap_files(&[&key])).unwrap();
        assert!(!passphrase_kept && was_plaintext);
        assert_eq!(keys_json(&plain)["format"], AGE_FORMAT);
        let loaded = Agent::load(&plain, &opts(&[&key], None)).unwrap();
        assert_eq!(fingerprint(&loaded), fingerprint(&agent));

        let sealed = dir.path().join("sealed");
        let agent = init(&sealed, &opts(&[], Some("pw")), None);
        let p = protect_keys(&sealed, &opts(&[], Some("pw")), &wrap_files(&[&key])).unwrap();
        assert!(p.passphrase_kept && !p.was_plaintext);
        assert!(
            Agent::load(&sealed, &opts(&[&key], None)).is_err(),
            "passphrase still needed"
        );
        let loaded = Agent::load(&sealed, &opts(&[&key], Some("pw"))).unwrap();
        assert_eq!(fingerprint(&loaded), fingerprint(&agent));

        // Re-protecting replaces the age layer: the old key no longer unlocks.
        let (new_key, _) = age_identity(dir.path(), "new.txt");
        protect_keys(
            &sealed,
            &opts(&[&key], Some("pw")),
            &wrap_files(&[&new_key]),
        )
        .unwrap();
        assert!(Agent::load(&sealed, &opts(&[&key], Some("pw"))).is_err());
        let loaded = Agent::load(&sealed, &opts(&[&new_key], Some("pw"))).unwrap();
        assert_eq!(fingerprint(&loaded), fingerprint(&agent));
    }

    #[test]
    fn protect_without_an_identity_to_verify_with_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        init(&home, &opts(&[], None), None);
        let before = fs::read(home.join("keys.json")).unwrap();
        let (_, recipient) = age_identity(dir.path(), "elsewhere.txt");
        let wrap = AgeWrap {
            identity_files: vec![],
            recipients: vec![recipient],
        };
        let e = protect_keys(&home, &opts(&[], None), &wrap).err().unwrap();
        assert!(format!("{e:#}").contains("nothing was written"), "{e:#}");
        assert_eq!(fs::read(home.join("keys.json")).unwrap(), before);
    }

    #[test]
    fn only_yubikey_stubs_are_kept_from_identity_files() {
        let text = "# Serial: 1, Slot: 1\n# Recipient: age1yubikey1abc\nAGE-PLUGIN-YUBIKEY-1ABC\n\
                    AGE-SECRET-KEY-1XYZ\nAGE-SECRET-KEY-PQ-1XYZ\n  AGE-PLUGIN-YUBIKEY-1DEF  \n\
                    AGE-PLUGIN-SNTRUP761X25519-1SECRET\n";
        assert_eq!(
            storable_stubs(text).collect::<Vec<_>>(),
            ["AGE-PLUGIN-YUBIKEY-1ABC", "AGE-PLUGIN-YUBIKEY-1DEF"]
        );
        assert!(has_unstorable_plugin_identity(text));
        assert!(!has_unstorable_plugin_identity("AGE-PLUGIN-YUBIKEY-1ABC\n"));
    }

    /// Stands in for an absent YubiKey: age-plugin-yubikey reports an error for its stanza.
    struct Unplugged;

    impl age::Identity for Unplugged {
        fn unwrap_stanza(
            &self,
            _: &age_core::format::Stanza,
        ) -> Option<Result<age_core::format::FileKey, age::DecryptError>> {
            Some(Err(age::DecryptError::KeyDecryptionFailed))
        }
    }

    #[test]
    fn an_identity_that_errors_does_not_hide_one_that_works() {
        let backup = age::pq::Identity::generate();
        let r = backup.to_public();
        let enc = age::Encryptor::with_recipients(std::iter::once(&r as _)).unwrap();
        let mut ct = Vec::new();
        let mut w = enc.wrap_output(&mut ct).unwrap();
        w.write_all(b"keys").unwrap();
        w.finish().unwrap();

        let ids: Vec<Box<dyn age::Identity + Send + Sync>> =
            vec![Box::new(Unplugged), Box::new(backup)];
        assert_eq!(unlock_with(&ct, &ids).unwrap().as_slice(), b"keys");

        let e = unlock_with(&ct, &ids[..1]).unwrap_err().to_string();
        assert!(
            e.contains("could not unlock the keys") && !e.contains("no identity matches"),
            "{e}"
        );
    }

    #[test]
    fn pin_from_the_environment_is_answered_a_bounded_number_of_times() {
        use age::Callbacks;
        let p = Prompts::new(&KeyOptions {
            pin: Some(Zeroizing::new("123456".into())),
            ..Default::default()
        });
        for _ in 0..MAX_PIN_ANSWERS {
            assert_eq!(
                p.request_passphrase("PIN").unwrap().expose_secret(),
                "123456"
            );
        }
        assert!(
            p.request_passphrase("PIN").is_none(),
            "no endless retry loop"
        );
        assert!(
            Prompts::new(&KeyOptions::default())
                .request_passphrase("PIN")
                .is_none()
        );
    }

    #[test]
    fn legacy_key_files_still_load() {
        let id = Identity::generate("m1").unwrap();
        let fp = id.enroll_request().fingerprint();
        let legacy_plain = serde_json::to_vec(&id).unwrap();
        let legacy_sealed =
            serde_json::to_vec(&sealed::seal(b"pw", &legacy_plain, KdfParams::TEST).unwrap())
                .unwrap();
        for (raw, pass) in [(legacy_plain, None), (legacy_sealed, Some("pw"))] {
            let d = decode(&raw, &opts(&[], pass)).unwrap();
            assert_eq!(d.identity.enroll_request().fingerprint(), fp);
        }
    }
}
