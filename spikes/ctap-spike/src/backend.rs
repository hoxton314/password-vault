//! What the spike needs from a CTAP2 library, so both backends run the same ceremonies.

use std::fmt;

use zeroize::Zeroizing;

/// A makeCredential request, built from the server's creation options.
pub struct MakeCredReq {
    /// SHA-256 of the clientDataJSON we wrote.
    pub client_data_hash: [u8; 32],
    pub rp_id: String,
    pub rp_name: String,
    pub user_id: Vec<u8>,
    pub user_name: String,
    pub user_display: String,
    /// COSE algorithm ids, in the server's order.
    pub algs: Vec<i64>,
    pub exclude: Vec<Vec<u8>>,
    /// credProtect level to ask for (1, 2 or 3).
    pub cred_protect: u8,
    /// Ask for a resident (discoverable) credential.
    pub rk: bool,
}

/// A getAssertion request.
pub struct AssertReq {
    pub client_data_hash: [u8; 32],
    pub rp_id: String,
    pub allow: Vec<Vec<u8>>,
    /// true: get UV through the PIN; false: user presence only (the D46 touch candidate).
    pub uv: bool,
}

/// What a getAssertion returns, as raw bytes.
pub struct AssertOut {
    pub credential_id: Vec<u8>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
}

/// Our classification of a library error. `surface` is how the library itself reported it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrClass {
    PinNotSet,
    WrongPin,
    PinAuthBlocked,
    PinBlocked,
    NoCredentials,
    Timeout,
    Cancelled,
    NoDevice,
    Unsupported,
    Other,
}

pub struct SpikeError {
    pub class: ErrClass,
    /// The library's own error text (Debug / strerror). Never contains the PIN.
    pub surface: String,
}

impl SpikeError {
    pub fn new(class: ErrClass, surface: impl Into<String>) -> Self {
        Self {
            class,
            surface: surface.into(),
        }
    }
}

impl fmt::Display for SpikeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "class={:?} library_said={}", self.class, self.surface)
    }
}

pub type Res<T> = Result<T, SpikeError>;

pub trait Backend {
    fn name(&self) -> &'static str;
    /// List devices and print getInfo. No touch, no PIN.
    fn info(&self) -> Res<()>;
    /// makeCredential with UV via PIN. Returns the WebAuthn attestationObject (CBOR).
    fn make_credential(&self, req: &MakeCredReq) -> Res<Vec<u8>>;
    /// getAssertion (UV via PIN, or UP only).
    fn get_assertion(&self, req: &AssertReq) -> Res<AssertOut>;
}

/// Reads the PIN from the terminal without echo. Empty input means "cancel".
pub fn prompt_pin(why: &str) -> Option<Zeroizing<String>> {
    let p = Zeroizing::new(
        rpassword::prompt_password(format!("YubiKey PIN for {why} (empty = cancel): "))
            .unwrap_or_default(),
    );
    if p.is_empty() { None } else { Some(p) }
}

/// Status line on stderr, so stdout stays the report.
pub fn note(backend: &str, msg: impl AsRef<str>) {
    eprintln!("[{backend}] {}", msg.as_ref());
}
