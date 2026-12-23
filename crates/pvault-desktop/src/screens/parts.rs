//! Pieces shared by the onboarding and management screens (unlock, welcome, sign-up, enrolment,
//! recovery, restore, devices, security keys, settings), drawn in design system C v2:
//!
//! * layout of the centred screens: the 400 px column of `L-Unlock` with its 32 px status
//!   footer, the brand, and the 520 px wizard column (the panes use `pvault_ui::blocks`, which
//!   is re-exported here so the screens can say `parts::section`);
//! * the security-key row and the small input builders the forms share;
//! * the forms shared by the wizards: the new master password with the D56 meter and the
//!   passphrase generator, the recovery-kit page (show, print to a file, delete the file) and the
//!   kit self-test (crypto §7.4).

use std::path::PathBuf;

use iced::widget::{Space, column, container, row, scrollable, text_input};
use iced::{Alignment, Element, Length, Padding};
use pvault_native::ipc::SecretField;
pub use pvault_ui::blocks::{
    bold, button_with_icon, command_span, confirm, icon_tile, mono_span, note, notice, pane,
    pane_header, plain, row_44, rows_card, section, setting_row, skeleton_bar, skeleton_card,
    spans,
};
use pvault_ui::fonts::{mono, ui_medium};
pub use pvault_ui::keys::{Chord, with_keys};
use pvault_ui::text;
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, Field, Icon, Tone, color, icons, layout, size, space};
use zeroize::Zeroizing;

use crate::ipc::Effect;
use crate::kit_print::{self, KIT_WARNING, KitMeta, PRINT_ADVICE};
use crate::secret_input::SecretInput;
use crate::strength::{self, StrengthView};
use crate::widgets::fmt_time;
// --- layout ---------------------------------------------------------------------------------------

/// The key mark at 32 px and the "password vault" wordmark (22/500). `dim` greys the mark (server
/// unreachable).
pub fn brand<'a, M: 'a>(dim: bool) -> Element<'a, M> {
    row![
        icons::mark(
            32.0,
            if dim {
                color::text_subtle()
            } else {
                color::text()
            }
        ),
        text("password vault")
            .size(size::TITLE)
            .font(ui_medium())
            .color(color::text())
    ]
    .spacing(space::M)
    .align_y(Alignment::Center)
    .into()
}

/// The centred 400 px column of `L-Unlock` (28 px between blocks), with the status footer at the
/// bottom of the window.
pub fn centred<'a, M: 'a>(blocks: Vec<Element<'a, M>>, footer: Element<'a, M>) -> Element<'a, M> {
    let main = container(
        scrollable(
            container(column(blocks).spacing(28).width(layout::COLUMN))
                .center_x(Length::Fill)
                .padding(Padding::from([space::XL, space::L])),
        )
        .height(Length::Shrink),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .align_y(Alignment::Center);
    column![main, footer].into()
}

/// The 32 px status footer (`L-Unlock`): surface fill, a hairline above, 12 px muted text; `left`
/// and `right` groups.
pub fn status_footer<'a, M: 'a>(left: Element<'a, M>, right: Element<'a, M>) -> Element<'a, M> {
    column![
        ui::divider(),
        container(
            row![container(left).width(Length::Fill).clip(true), right]
                .spacing(space::L)
                .align_y(Alignment::Center)
        )
        .height(32)
        .width(Length::Fill)
        .padding(Padding::from([0.0, space::L]))
        .align_y(Alignment::Center)
        .style(pvault_ui::style::surface),
    ]
    .into()
}

/// The server's host for display (`https://` and a trailing `/` dropped).
pub fn host(server: &str) -> &str {
    server
        .strip_prefix("https://")
        .or_else(|| server.strip_prefix("http://"))
        .unwrap_or(server)
        .trim_end_matches('/')
}

// --- notices and banners --------------------------------------------------------------------------

/// The error banner of a failed call.
pub fn error_banner<'a, M: 'a>(e: &'a str) -> Element<'a, M> {
    ui::banner(Tone::Danger, "", e, None)
}

// --- buttons --------------------------------------------------------------------------------------

/// A regular-size button (shorthand for `ui::button`).
pub fn button<'a, M: Clone + 'a>(
    label: &'a str,
    kind: ButtonKind,
    hint: Option<&'a str>,
    on_press: Option<M>,
) -> Element<'a, M> {
    ui::button(label, kind, ButtonSize::Regular, hint, on_press).into()
}

/// The busy state of a button (spinner + "Unlocking…", not clickable).
pub fn busy<'a, M: Clone + 'a>(label: &'a str, kind: ButtonKind) -> Element<'a, M> {
    ui::button_busy(label, kind, ButtonSize::Regular, 0.0).into()
}

/// A wizard's action row: `left` (Back, Abort…), then the buttons on the right.
pub fn actions<'a, M: 'a>(left: Vec<Element<'a, M>>, right: Vec<Element<'a, M>>) -> Element<'a, M> {
    let mut r = row(left).spacing(space::S).align_y(Alignment::Center);
    r = r.push(Space::new().width(Length::Fill));
    for b in right {
        r = r.push(b);
    }
    r.into()
}

// --- rows -----------------------------------------------------------------------------------------

/// The date part of [`fmt_time`] (`2026-11-15`).
pub fn date(ms: i64) -> String {
    fmt_time(ms).chars().take(10).collect()
}

// --- inputs ---------------------------------------------------------------------------------------

/// A labelled, masked, sunken 40 px input in Fira Code (master password, PIN, setup token), with
/// the error line under it.
pub fn secret_field<'a, M: Clone + 'a>(
    id: &'static str,
    label: &'a str,
    value: &'a SecretInput,
    on_input: Option<fn(SecretInput) -> M>,
    on_submit: Option<M>,
    err: Option<&'a str>,
) -> Element<'a, M> {
    let mut i = ui::secret_input("", value.expose(), err.is_some())
        .id(id)
        .on_submit_maybe(on_submit);
    if let Some(f) = on_input {
        i = i.on_input(move |s| f(SecretInput::new(s)));
    }
    ui::field(label, i, err)
}

/// A labelled 34 px text input with the error line under it.
pub fn text_field<'a, M: Clone + 'a>(
    id: &'static str,
    label: &'a str,
    value: &'a str,
    on_input: Option<fn(String) -> M>,
    on_submit: Option<M>,
    err: Option<&'a str>,
) -> Element<'a, M> {
    let i = ui::input(
        "",
        value,
        if err.is_some() {
            Field::Error
        } else {
            Field::Normal
        },
    )
    .id(id)
    .on_input_maybe(on_input)
    .on_submit_maybe(on_submit);
    ui::field(label, i, err)
}

/// A small number input for settings rows (72 px, Fira Code) with its unit after it.
pub fn number_input<'a, M: Clone + 'a>(
    id: &'static str,
    value: &'a str,
    unit: &'a str,
    on_input: Option<fn(String) -> M>,
    on_submit: Option<M>,
) -> Element<'a, M> {
    row![
        ui::input("", value, Field::Normal)
            .font(mono())
            .id(id)
            .width(72)
            .on_input_maybe(on_input)
            .on_submit_maybe(on_submit),
        container(ui::caption(unit)).width(40),
    ]
    .spacing(space::S)
    .align_y(Alignment::Center)
    .into()
}

/// An inline rename field (a row's name while renaming).
pub fn rename_input<'a, M: Clone + 'a>(
    id: &'static str,
    value: &'a str,
    on_input: fn(String) -> M,
    on_submit: M,
) -> Element<'a, M> {
    pvault_ui::kreatura::focus_frame(
        text_input("", value)
            .id(id)
            .size(size::BODY)
            .font(pvault_ui::fonts::ui())
            .padding(Padding::from([5.0, 8.0]))
            .style(pvault_ui::style::text_input(Field::Normal))
            .on_input(on_input)
            .on_submit(on_submit)
            .width(Length::Fill),
    )
}

// --- new master password --------------------------------------------------------------------------

/// The new-MP field.
pub const NEW_MP_INPUT: &str = "new-mp";
/// The confirm field.
pub const CONFIRM_MP_INPUT: &str = "new-mp-confirm";

/// New master password + confirmation + meter (+ the 7-word generator).
#[derive(Default)]
pub struct MpForm {
    mp: SecretInput,
    confirm: SecretInput,
    strength: Option<StrengthView>,
    /// Generation of the typed value; the meter's answer must match it.
    typed_gen: u64,
    strength_gen: u64,
    /// A passphrase from the generator, shown until the field changes.
    generated: Option<SecretInput>,
    /// Why the generator failed, if it did.
    gen_error: Option<String>,
}

/// MP form messages.
#[derive(Debug, Clone)]
pub enum MpMsg {
    /// MP typed.
    Mp(SecretInput),
    /// Confirmation typed.
    Confirm(SecretInput),
    /// The meter's estimate for generation `.0`.
    Strength(u64, StrengthView),
    /// Generate a 7-word passphrase (core's diceware generator, D33).
    Generate,
}

impl MpForm {
    /// Handles a message. `user_input` = the username (zxcvbn treats it as known).
    pub fn update(&mut self, m: MpMsg, user_input: &str) -> Effect<MpMsg> {
        match m {
            MpMsg::Mp(v) => {
                if self.generated.as_ref().is_some_and(|g| !g.same_as(&v)) {
                    self.generated = None;
                }
                self.typed_gen += 1;
                self.mp = v.clone();
                self.strength = None;
                if v.is_empty() {
                    return Effect::None;
                }
                Effect::Task(strength::task(
                    v,
                    user_input.to_owned(),
                    self.typed_gen,
                    MpMsg::Strength,
                ))
            }
            MpMsg::Confirm(v) => {
                self.confirm = v;
                Effect::None
            }
            MpMsg::Strength(g, v) => {
                if g == self.typed_gen {
                    self.strength_gen = g;
                    self.strength = Some(v);
                }
                Effect::None
            }
            MpMsg::Generate => {
                use pvault_core::generator::{PassphraseOptions, generate_passphrase};
                match generate_passphrase(
                    &mut pvault_core::rng::OsRng,
                    &PassphraseOptions::default(),
                ) {
                    Ok(g) => {
                        let v = SecretInput::new(g.secret.expose_secret().to_owned());
                        self.gen_error = None;
                        self.confirm = SecretInput::default();
                        self.generated = Some(v.clone());
                        self.update(MpMsg::Mp(v), user_input)
                            .and(Effect::Focus(CONFIRM_MP_INPUT))
                    }
                    Err(e) => {
                        self.gen_error = Some(format!("The generator failed: {e}"));
                        Effect::None
                    }
                }
            }
        }
    }

    /// Strong enough (for the current value) and confirmed.
    pub fn ready(&self) -> bool {
        self.problem().is_none()
    }

    /// Why not ready.
    pub fn problem(&self) -> Option<&'static str> {
        if self.mp.is_empty() {
            return Some("Choose a master password.");
        }
        match &self.strength {
            Some(s) if self.strength_gen == self.typed_gen && s.accepted => {}
            Some(_) => return Some("Too weak. Make it longer, or use more words."),
            None => return Some("Checking strength…"),
        }
        if !self.mp.same_as(&self.confirm) {
            return Some("The two entries differ.");
        }
        None
    }

    /// The MP for the request.
    pub fn field(&self) -> SecretField {
        self.mp.to_field()
    }

    /// Wipes both fields.
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    fn meter(&self) -> Element<'_, MpMsg> {
        if self.mp.is_empty() {
            return ui::hint(
                "At least 80 bits: 7 random words from the list, or 20+ truly random characters.",
            )
            .into();
        }
        match self.strength.as_ref() {
            None => ui::hint("Checking strength…").into(),
            Some(s) => {
                // A refused password never draws past the marker (D56 decides, not the bits).
                let bits = if s.accepted { s.bits } else { s.bits.min(79.0) };
                ui::strength_meter(bits, s.accepted, s.message())
            }
        }
    }

    /// The view: the password, the meter with its teaching line, the generator, then the
    /// confirmation.
    pub fn view(&self, enabled: bool) -> Element<'_, MpMsg> {
        let differs = !self.confirm.is_empty() && !self.mp.same_as(&self.confirm);
        let mut c = column![
            secret_field(
                NEW_MP_INPUT,
                "Master password",
                &self.mp,
                enabled.then_some(MpMsg::Mp as fn(SecretInput) -> MpMsg),
                None,
                None,
            ),
            self.meter(),
            button(
                "Generate a 7-word passphrase",
                ButtonKind::Secondary,
                None,
                enabled.then_some(MpMsg::Generate),
            ),
        ]
        .spacing(space::S);
        if let Some(g) = self.generated.as_ref().filter(|g| g.same_as(&self.mp)) {
            c = c.push(
                container(
                    column![
                        ui::secret_text(g.expose(), size::SUBTITLE),
                        ui::caption(
                            "Learn it now, then type it into the field below. It is shown only \
                             here, and only until you change it."
                        ),
                    ]
                    .spacing(space::S),
                )
                .padding(space::M)
                .width(Length::Fill)
                .style(pvault_ui::style::sunken),
            );
        }
        if let Some(e) = &self.gen_error {
            c = c.push(ui::error_line(e.as_str()));
        }
        c = c.push(Space::new().height(space::XS));
        c = c.push(secret_field(
            CONFIRM_MP_INPUT,
            "Type it again",
            &self.confirm,
            enabled.then_some(MpMsg::Confirm as fn(SecretInput) -> MpMsg),
            None,
            differs.then_some("The two entries differ."),
        ));
        c.into()
    }
}

// --- recovery kit ---------------------------------------------------------------------------------

/// The kit split for display: `(prefix, upper-cased text)`; the groups are
/// `text.split('-')` after the prefix. Zeroizing: it is the kit.
fn kit_display(kit: &str) -> (&'static str, Zeroizing<String>) {
    let upper = Zeroizing::new(kit.trim().to_ascii_uppercase());
    let prefix = if upper.starts_with("PV1-") || upper.as_str() == "PV1" {
        "PV1"
    } else {
        ""
    };
    (prefix, upper)
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

/// The kit page: the kit (until the user moves on), the print file and its deletion.
pub struct KitPage {
    kit: Option<Zeroizing<String>>,
    meta: KitMeta,
    path: String,
    written: Option<PathBuf>,
    status: Option<(Tone, String)>,
    /// The user ticked "I wrote it down".
    pub acknowledged: bool,
    /// The app deletes the written file itself (Windows, OC-5: [`kit_print::janitor`]).
    auto_delete: bool,
}

impl Drop for KitPage {
    /// The page goes away for any reason (dialog closed, flow left or finished): on Windows the
    /// written file goes with it (crypto §7.2, OC-5).
    fn drop(&mut self) {
        self.auto_delete_now();
    }
}

/// Kit page messages.
#[derive(Debug, Clone)]
pub enum KitMsg {
    /// Path typed.
    Path(String),
    /// Write the printable page.
    Write,
    /// Written (or why not).
    Written(Result<PathBuf, String>),
    /// Open the written page in the default browser.
    Open,
    /// Delete the written page.
    Delete,
    /// Deleted (or why not).
    Deleted(Result<(), String>),
}

impl KitPage {
    /// A page for `kit` (from `Reply::RecoveryKit`).
    pub fn new(kit: &SecretField, meta: KitMeta) -> Self {
        Self {
            kit: kit.expose_str().map(|s| Zeroizing::new(s.to_owned())),
            meta,
            path: kit_print::default_path().display().to_string(),
            written: None,
            status: None,
            acknowledged: false,
            auto_delete: kit_print::AUTO_DELETE,
        }
    }

    /// Windows: hands the written file to the janitor for deletion now. `true` if there was one.
    fn auto_delete_now(&mut self) -> bool {
        if !self.auto_delete {
            return false;
        }
        match self.written.take() {
            Some(p) => {
                kit_print::janitor::delete_soon(p);
                true
            }
            None => false,
        }
    }

    /// Whether the user still has to delete the written file by hand (Linux; on Windows the app
    /// does it).
    pub fn needs_manual_delete(&self) -> bool {
        self.written.is_some() && !self.auto_delete
    }

    /// Whether the kit text is still held.
    pub fn has_kit(&self) -> bool {
        self.kit.is_some()
    }

    /// Drops the kit text (the user goes on to the self-test from paper). That is the owner's
    /// "it's written down", so on Windows the printable file is deleted now (OC-5).
    pub fn forget_kit(&mut self) {
        self.kit = None;
        if self.auto_delete_now() {
            self.status = Some((Tone::Safe, "The printable file is being deleted.".into()));
        }
    }

    /// Takes a new kit text (shown again).
    pub fn set_kit(&mut self, kit: &SecretField) {
        self.kit = kit.expose_str().map(|s| Zeroizing::new(s.to_owned()));
        self.acknowledged = false;
    }

    /// The printable file still on disk, if any.
    #[cfg(test)]
    pub fn written_file(&self) -> Option<&PathBuf> {
        self.written.as_ref()
    }

    /// Handles a message.
    pub fn update(&mut self, m: KitMsg) -> Effect<KitMsg> {
        match m {
            KitMsg::Path(p) => self.path = p,
            KitMsg::Write => {
                let Some(kit) = &self.kit else {
                    return Effect::None;
                };
                let html = kit_print::render_html(kit, &self.meta);
                let path = PathBuf::from(self.path.trim());
                return Effect::Task(iced::Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            kit_print::write_private(&path, &html)
                                .map(|()| path)
                                .map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(e.to_string()))
                    },
                    KitMsg::Written,
                ));
            }
            KitMsg::Written(Ok(p)) => {
                let text = if self.auto_delete {
                    kit_print::janitor::track(p.clone(), now_ms());
                    format!(
                        "Written to {}. Open it in a private browser window and print. It is \
                         deleted when you go on, when this page closes, and after 10 minutes at \
                         the latest.",
                        p.display()
                    )
                } else {
                    format!(
                        "Written to {}. Open it in a browser, print, then delete it here.",
                        p.display()
                    )
                };
                self.status = Some((Tone::Attention, text));
                self.written = Some(p);
            }
            KitMsg::Written(Err(e)) => {
                self.status = Some((Tone::Danger, format!("Couldn't write the file: {e}")));
            }
            KitMsg::Open => {
                // Windows: ShellExecuteW "open" on the absolute path (kit_print::open_in_browser).
                #[cfg(windows)]
                if let Some(p) = &self.written
                    && let Err(e) = kit_print::open_in_browser(p)
                {
                    self.status = Some((Tone::Danger, format!("Couldn't open the page: {e}")));
                }
                #[cfg(unix)]
                if let Some(p) = &self.written {
                    // The user's default browser; nothing is passed but the path.
                    if let Err(e) = std::process::Command::new("xdg-open").arg(p).spawn() {
                        self.status = Some((Tone::Danger, format!("Couldn't run xdg-open: {e}")));
                    }
                }
            }
            KitMsg::Delete => {
                if let Some(p) = self.written.clone() {
                    return Effect::Task(iced::Task::perform(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                kit_print::shred(&p).map_err(|e| e.to_string())
                            })
                            .await
                            .unwrap_or_else(|e| Err(e.to_string()))
                        },
                        KitMsg::Deleted,
                    ));
                }
            }
            KitMsg::Deleted(Ok(())) => {
                self.written = None;
                self.status = Some((
                    Tone::Safe,
                    "The printable file was overwritten and deleted.".into(),
                ));
            }
            KitMsg::Deleted(Err(e)) => {
                // Windows: the janitor retries for a minute, then the window warns (OC-5).
                let retrying = self.auto_delete_now();
                self.status = Some((
                    Tone::Danger,
                    if retrying {
                        format!("Couldn't delete the file yet ({e}). Retrying for a minute.")
                    } else {
                        format!("Couldn't delete the file: {e}")
                    },
                ));
            }
        }
        Effect::None
    }

    /// The view (board 10, "Sign-up 3 · recovery kit"): the kit in numbered groups, three to a
    /// line, on the sunken surface; the "write it down" warning with the D18 text; then printing
    /// (CR-19: the advice, the path, "Print the kit" = write the page, then open and delete it).
    /// The screen's action row carries "I wrote it down".
    pub fn view(&self, compact: bool) -> Element<'_, KitMsg> {
        let has_kit = self.kit.is_some();
        let mut c = column![].spacing(20);
        match &self.kit {
            Some(kit) => {
                let (prefix, upper) = kit_display(kit);
                let groups: Vec<&str> = upper
                    .split('-')
                    .filter(|g| !g.is_empty())
                    .skip(usize::from(!prefix.is_empty()))
                    .collect();
                c = c.push(pvault_ui::v3_setup::kit_groups(prefix, &groups, compact));
                c = c.push(pvault_ui::v3_setup::callout(
                    Tone::Attention,
                    "Write it down by hand now.",
                    "This app doesn't keep it, so it can't be shown again once you're done here. \
                     With it, anyone can reset your account after a 24 h warning to all your \
                     devices. Keep it away from this computer.",
                ));
                c = c.push(note(KIT_WARNING).color(color::text_muted()));
            }
            None => {
                c = c.push(ui::banner(
                    Tone::Info,
                    "",
                    "The kit is no longer on screen.",
                    None,
                ));
            }
        }
        let can_write = self.written.is_none() && has_kit;
        let mut path = ui::input("/run/user/1000/page.html", &self.path, Field::Normal)
            .font(mono())
            .id("kit-path");
        if can_write {
            path = path.on_input(KitMsg::Path);
        }
        let mut print = column![
            row![
                ui::button(
                    "Print the kit",
                    ButtonKind::Secondary,
                    ButtonSize::Regular,
                    Some("Ctrl+P"),
                    can_write.then_some(KitMsg::Write),
                ),
                container(path).width(Length::Fill),
            ]
            .spacing(space::S)
            .align_y(Alignment::Center),
            ui::caption(PRINT_ADVICE),
        ]
        .spacing(space::S);
        if self.written.is_some() {
            print = print.push(
                row![
                    button_with_icon(
                        Icon::Open,
                        "Open in browser",
                        ButtonKind::Secondary,
                        None,
                        Some(KitMsg::Open)
                    ),
                    button_with_icon(
                        Icon::Delete,
                        "Delete the file",
                        ButtonKind::Secondary,
                        None,
                        Some(KitMsg::Delete)
                    ),
                ]
                .spacing(space::S),
            );
        }
        if let Some((tone, s)) = &self.status {
            print = print.push(ui::banner(*tone, "", s.as_str(), None));
        }
        c = c.push(print);
        c.into()
    }

    /// Whether "Print the kit" (Ctrl+P) can write the page now.
    pub fn can_print(&self) -> bool {
        self.written.is_none() && self.kit.is_some()
    }
}

// --- kit self-test --------------------------------------------------------------------------------

/// The self-test field.
pub const CHECK_INPUT: &str = "kit-check";

/// The self-test: the user types the kit back from paper; a local parse catches typos first
/// (with the core's "typo in group N?" hint), then the daemon tests it against the bundle.
#[derive(Default)]
pub struct KitCheck {
    typed: SecretInput,
    /// Local parse problem to show.
    pub hint: Option<String>,
    /// The group the core's checksum hint points at (1–14), for "Check what you wrote: … doesn't
    /// fit". The group's text is read from the field at view time, never stored.
    pub typo_group: Option<usize>,
}

/// Self-test messages.
#[derive(Debug, Clone)]
pub enum CheckMsg {
    /// Typed.
    Typed(SecretInput),
    /// Enter (the parent sends the check).
    Submit,
}

impl KitCheck {
    /// Handles typing.
    pub fn update(&mut self, m: CheckMsg) {
        match m {
            CheckMsg::Typed(v) => {
                self.typed = v;
                self.hint = None;
                self.typo_group = None;
            }
            CheckMsg::Submit => {}
        }
    }

    /// Checks locally; `Some(field)` when it parses (send it), else sets the hint.
    pub fn take_if_valid(&mut self) -> Option<SecretField> {
        self.typo_group = None;
        match pvault_core::kdf::RecoveryKey::parse_printed(self.typed.expose()) {
            Ok(_key) => {
                self.hint = None;
                Some(self.typed.to_field())
            }
            Err(e) => {
                use pvault_core::kdf::RecoveryKitError as E;
                self.hint = Some(match e {
                    E::WrongLength { symbols } => format!(
                        "{symbols} symbols typed; the kit has 56 (14 groups of 4), plus PV1 if you like."
                    ),
                    E::InvalidCharacter { group: Some(g) } => {
                        format!("Group {g} has a character that can't be in a kit.")
                    }
                    E::InvalidCharacter { group: None } => {
                        "A character that can't be in a kit (only 0-9 and A-Z without U).".into()
                    }
                    E::BadPrefix => "The kit starts with PV1.".into(),
                    E::NonzeroPadding => {
                        "The last symbol of group 13 is not possible. Check it.".into()
                    }
                    E::BadChecksum {
                        group_hint: Some(g),
                    } => {
                        self.typo_group = Some(usize::from(g));
                        format!("Typo in group {g}?")
                    }
                    E::BadChecksum { group_hint: None } => {
                        "There's a typo somewhere. Check each group.".into()
                    }
                });
                None
            }
        }
    }

    /// Wipes the field.
    pub fn clear(&mut self) {
        self.typed = SecretInput::default();
    }

    /// Something typed.
    pub fn is_empty(&self) -> bool {
        self.typed.is_empty()
    }

    /// What the user typed as group `g` (1–14): the field's text without spaces and hyphens,
    /// upper-cased, `PV1` dropped when it leads a full-length kit. `None` when it doesn't reach
    /// that group.
    pub fn typed_group(&self, g: usize) -> Option<Zeroizing<String>> {
        let symbols: Zeroizing<String> = Zeroizing::new(
            self.typed
                .expose()
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .flat_map(char::to_uppercase)
                .collect(),
        );
        let n = symbols.chars().count();
        let skip = if n == 59 && symbols.starts_with("PV1") {
            3
        } else {
            0
        };
        let start = skip + g.checked_sub(1)? * 4;
        let group: String = symbols.chars().skip(start).take(4).collect();
        (group.chars().count() == 4).then(|| Zeroizing::new(group))
    }

    /// The error line: the parse problem, and for a checksum hint the group as typed ("Typo in
    /// group 13? Check what you wrote: X7RB doesn't fit.").
    fn error(&self) -> Option<String> {
        let hint = self.hint.as_deref()?;
        Some(
            match self
                .typo_group
                .and_then(|g| self.typed_group(g).map(|t| (g, t)))
            {
                Some((g, t)) => {
                    format!(
                        "Typo in group {g}? Check what you wrote: {} doesn't fit.",
                        *t
                    )
                }
                None => hint.to_owned(),
            },
        )
    }

    /// The view (board 10, "Sign-up 4"): the mono field under `label`, the error line pointing at a
    /// group, then what is forgiven. Enter sends [`CheckMsg::Submit`].
    pub fn view(&self, enabled: bool, label: &'static str) -> Element<'_, CheckMsg> {
        let err = self.error();
        let mut input = ui::mono_input(
            "PV1-XXXX-XXXX-…",
            self.typed.expose(),
            if err.is_some() {
                Field::Error
            } else {
                Field::Normal
            },
        )
        .id(CHECK_INPUT);
        if enabled {
            input = input
                .on_input(|s| CheckMsg::Typed(SecretInput::new(s)))
                .on_submit(CheckMsg::Submit);
        }
        let mut field = column![ui::caption(label), input].spacing(6);
        if let Some(e) = err {
            field = field.push(ui::error_line(e));
        }
        column![
            field,
            ui::hint(
                "Spaces, hyphens and case don't matter. I and L are read as 1, O as 0. It is \
                 checked on this device first."
            ),
        ]
        .spacing(space::S)
        .into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mp_form_needs_a_current_accepted_estimate_and_a_match() {
        let mut f = MpForm::default();
        assert!(!f.ready());
        let mp = SecretInput::new("abacus zoom abdomen fiddle gravy nutmeg uptown".into());
        let e = f.update(MpMsg::Mp(mp.clone()), "owner");
        assert!(matches!(e, Effect::Task(_)));
        assert_eq!(f.problem(), Some("Checking strength…"));
        let v = strength::estimate(&mp, &["owner"]);
        f.update(MpMsg::Strength(1, v.clone()), "owner");
        assert_eq!(f.problem(), Some("The two entries differ."));
        f.update(MpMsg::Confirm(mp.clone()), "owner");
        assert!(f.ready());
        // Typing on invalidates the estimate; a stale answer is ignored.
        let mp2 = SecretInput::new("short".into());
        f.update(MpMsg::Mp(mp2.clone()), "owner");
        f.update(MpMsg::Strength(1, v), "owner");
        assert!(!f.ready());
        f.update(MpMsg::Strength(2, strength::estimate(&mp2, &[])), "owner");
        assert_eq!(
            f.problem(),
            Some("Too weak. Make it longer, or use more words.")
        );
    }

    #[test]
    fn generator_fills_the_password_and_shows_it_until_changed() {
        let mut f = MpForm::default();
        let e = f.update(MpMsg::Generate, "owner");
        assert!(matches!(e, Effect::Batch(_)), "strength task + focus");
        let g = f.generated.clone().expect("generated");
        assert_eq!(g.expose().split(' ').count(), 7, "7 words");
        assert!(g.same_as(&f.mp));
        assert!(f.confirm.is_empty(), "the user types it again");
        f.update(MpMsg::Mp(SecretInput::new("other".into())), "owner");
        assert!(f.generated.is_none(), "hidden once changed");
    }

    #[test]
    fn hosts() {
        assert_eq!(
            host("https://passwords.example.com/"),
            "passwords.example.com"
        );
        assert_eq!(
            host("unix:/run/x (development server)"),
            "unix:/run/x (development server)"
        );
    }

    #[test]
    fn kit_check_refuses_typos_locally() {
        let mut c = KitCheck::default();
        c.update(CheckMsg::Typed(SecretInput::new("PV1-0000".into())));
        assert!(c.take_if_valid().is_none());
        assert!(c.hint.as_deref().unwrap_or("").contains("symbols typed"));
    }

    #[test]
    fn typed_group_reads_the_field_with_or_without_the_prefix() {
        let kit = "PV1-0000-1111-2222-3333-4444-5555-6666-7777-8888-9999-AAAA-BBBB-X7RB-DDDD";
        let mut c = KitCheck::default();
        c.update(CheckMsg::Typed(SecretInput::new(kit.into())));
        assert_eq!(
            c.typed_group(13).as_deref().map(String::as_str),
            Some("X7RB")
        );
        assert_eq!(
            c.typed_group(1).as_deref().map(String::as_str),
            Some("0000")
        );
        c.update(CheckMsg::Typed(SecretInput::new(kit[4..].to_lowercase())));
        assert_eq!(
            c.typed_group(13).as_deref().map(String::as_str),
            Some("X7RB")
        );
        assert!(c.typed_group(15).is_none() && c.typed_group(0).is_none());
        c.typo_group = Some(13);
        c.hint = Some("Typo in group 13?".into());
        assert_eq!(
            c.error().as_deref(),
            Some("Typo in group 13? Check what you wrote: X7RB doesn't fit.")
        );
    }

    fn written_page(name: &str, auto_delete: bool) -> (KitPage, PathBuf) {
        let dir = std::env::temp_dir().join(format!("pvd-kitpage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join(name);
        std::fs::write(&f, "synthetic kit page").unwrap();
        let mut p = KitPage::new(&SecretField::from_str_copy("PV1-AAAA"), KitMeta::default());
        p.auto_delete = auto_delete;
        let _ = p.update(KitMsg::Written(Ok(f.clone())));
        (p, f)
    }

    fn wait_gone(f: &std::path::Path) -> bool {
        for _ in 0..200 {
            if !f.exists() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        false
    }

    /// OC-5: on Windows the written page is deleted when the owner confirms it's written down.
    #[test]
    fn auto_delete_on_written_down() {
        let (mut p, f) = written_page("page-0000000000b1.html", true);
        assert!(!p.needs_manual_delete());
        p.forget_kit();
        assert!(p.written_file().is_none());
        assert!(wait_gone(&f), "deleted after 'I wrote it down'");
    }

    /// OC-5: … and when the page goes away for any reason (the dialog closed).
    #[test]
    fn auto_delete_on_close() {
        let (p, f) = written_page("page-0000000000b2.html", true);
        drop(p);
        assert!(wait_gone(&f), "deleted when the page closed");
    }

    /// Linux keeps the manual delete (tmpfs), unchanged.
    #[test]
    fn no_auto_delete_on_linux_policy() {
        let (mut p, f) = written_page("page-0000000000b3.html", false);
        assert!(p.needs_manual_delete());
        p.forget_kit();
        drop(p);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(f.exists());
        std::fs::remove_file(&f).unwrap();
    }

    #[test]
    fn kit_page_forgets_the_kit() {
        let mut p = KitPage::new(&SecretField::from_str_copy("PV1-AAAA"), KitMeta::default());
        assert!(p.has_kit());
        assert!(matches!(p.update(KitMsg::Write), Effect::Task(_)));
        p.forget_kit();
        assert!(!p.has_kit());
        assert!(
            matches!(p.update(KitMsg::Write), Effect::None),
            "nothing to print any more"
        );
    }
}
