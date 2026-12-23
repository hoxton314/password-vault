//! The panel's look (design C v2, board 07b `L-TrayPeek`). Every row is checked for its
//! worst-case width at 360 px: long text is clipped or ellipsized, and links and notes that could
//! run long get their own line (iced draws overlapping text rather than wrapping a row).

use iced::widget::text::Wrapping;
use iced::widget::{Space, button, column, container, row, scrollable, slider, text_input};
use iced::{Alignment, Border, Color, Element, Length, Padding, Shadow};
use pvault_native::ipc::{CopyWhat, ItemSummary};
use pvault_ui::text;
use pvault_ui::widget::{self as ui, ButtonSize};
use pvault_ui::{ButtonKind, Glyph, Icon, Tone, color, fonts, icons, radius, size, space};

use super::{
    Act, Clip, GenMode, MAX_PASSPHRASE_WORDS, MAX_UI_LENGTH, MIN_UI_LENGTH, MIN_WORDS, Message,
    OwnPrompt, Panel, QUICK_PIN_ID, REAUTH_ID, SEARCH_ID, Tab, UNLOCK_ID, View, c, reason_text,
};

/// Text widths are bounded by characters: Fira Code 11 px is ~6.6 px a character, Space Grotesk 14
/// about 7.5 on average.
const TITLE_CHARS: usize = 30;
const HOST_CHARS: usize = 40;
const APP_CHARS: usize = 18;
/// The tab bar's height (the segmented control and its bottom margin).
const TAB_BAR: u32 = 40;

fn frame(_: &iced::Theme) -> container::Style {
    container::Style {
        background: Some(color::raised().into()),
        border: Border {
            color: color::border_strong(),
            width: 1.0,
            radius: pvault_ui::style::corner(radius::M).into(),
        },
        text_color: Some(color::text()),
        shadow: Shadow::default(),
        snap: true,
    }
}

fn strip(fill: Color) -> impl Fn(&iced::Theme) -> container::Style {
    move |_| container::Style {
        background: Some(fill.into()),
        text_color: Some(color::text()),
        ..container::Style::default()
    }
}

fn boxed(fill: Color, edge: Color) -> impl Fn(&iced::Theme) -> container::Style {
    move |_| pvault_ui::style::boxed(Some(fill), Some(edge), radius::S)
}

/// A 28 px icon button (the selected row's actions, back).
fn small_icon<'a>(ic: Icon, on: Option<Message>, primary: bool) -> Element<'a, Message> {
    small_icon_on(ic, on, primary, false)
}

/// [`small_icon`]; `on_selection`: it sits on a selected row (the icon follows the fill).
fn small_icon_on<'a>(
    ic: Icon,
    on: Option<Message>,
    primary: bool,
    on_selection: bool,
) -> Element<'a, Message> {
    let fg = if primary {
        color::on_accent()
    } else if on_selection {
        color::on_selection_or(color::text())
    } else {
        color::text()
    };
    let enabled = on.is_some();
    let b = button(
        container(icons::icon(ic, 15.0, fg))
            .center_x(Length::Fill)
            .center_y(Length::Fill),
    )
    .width(28)
    .height(28)
    .padding(0)
    .on_press_maybe(on);
    if primary {
        pvault_ui::kreatura::cut_button(
            b.style(pvault_ui::style::button(ButtonKind::Primary)),
            ButtonKind::Primary,
            enabled,
            false,
        )
    } else {
        b.style(pvault_ui::style::icon_button(false)).into()
    }
}

fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .rsplit('@')
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// `alice · git.example.com`.
pub fn row_subtitle(i: &ItemSummary) -> String {
    let user = i.subtitle.as_deref().map(c).filter(|s| !s.is_empty());
    let host = i
        .urls
        .first()
        .map(|u| c(&host_of(u)))
        .filter(|s| !s.is_empty());
    match (user, host) {
        (Some(u), Some(h)) => format!("{u} · {h}"),
        (Some(u), None) => u,
        (None, Some(h)) => h,
        (None, None) => i.kind.replace('_', " "),
    }
}

fn mono<'a>(s: impl Into<String>, px: f32, fg: Color) -> iced::widget::Text<'a> {
    text(s.into())
        .size(px)
        .font(fonts::mono())
        .shaping(fonts::MONO_SHAPING)
        .wrapping(Wrapping::None)
        .color(fg)
}

impl Panel {
    /// The whole panel.
    pub fn view(&self) -> Element<'_, Message> {
        let body: Element<'_, Message> = if let Some(e) = &self.failed {
            self.failed_view(e)
        } else if !self.ready {
            self.loading_view()
        } else {
            match &self.view {
                View::Home | View::Pastes => self.tabs(),
                View::Peek(id) => self.peek(id.as_str()),
                View::Generate => self.generator(),
                View::Locked | View::Confirm => self.unlock_view(),
                View::SetPin => self.set_pin_view(),
            }
        };
        container(body)
            .width(Length::Fill)
            .height(Length::Fill)
            .clip(true)
            .style(frame)
            .into()
    }

    fn loading_view(&self) -> Element<'_, Message> {
        column![
            self.header_bar(
                icons::glyph(Glyph::DotRing, 9.0, color::text_muted()),
                "Connecting…".into(),
                None
            ),
            container(
                column![
                    pvault_ui::blocks::skeleton_bar(220.0, 12.0, color::border()),
                    pvault_ui::blocks::skeleton_bar(160.0, 12.0, color::border()),
                ]
                .spacing(space::S)
            )
            .padding(space::L),
        ]
        .into()
    }

    fn failed_view<'a>(&'a self, e: &'a str) -> Element<'a, Message> {
        column![
            self.header_bar(
                icons::glyph(Glyph::DotSquare, 9.0, color::danger()),
                "Password Vault isn't running".into(),
                None
            ),
            container(
                column![
                    ui::error_line(ui::ellipsize(&c(e), 80).into_owned()),
                    ui::caption("Check it with: systemctl --user status pvault-daemon"),
                ]
                .spacing(space::S)
            )
            .padding(space::L),
        ]
        .into()
    }

    /// The 40 px header strip: a mark, the status line, an optional button on the right.
    fn header_bar<'a>(
        &'a self,
        mark: Element<'a, Message>,
        line: String,
        right: Option<Element<'a, Message>>,
    ) -> Element<'a, Message> {
        let mut r = row![
            mark,
            container(
                text(line)
                    .size(size::CAPTION)
                    .wrapping(Wrapping::None)
                    .color(color::text_muted())
            )
            .width(Length::Fill)
            .clip(true)
        ]
        .spacing(space::S)
        .align_y(Alignment::Center);
        if let Some(x) = right {
            r = r.push(x);
        }
        column![
            container(r)
                .height(40)
                .width(Length::Fill)
                .padding(Padding {
                    top: 0.0,
                    right: 6.0,
                    bottom: 0.0,
                    left: 12.0,
                })
                .align_y(Alignment::Center)
                .style(strip(color::surface())),
            ui::divider(),
        ]
        .into()
    }

    fn lock_line(&self) -> String {
        match self.status.idle_lock_in_seconds {
            Some(s) if s >= 60 => format!("Unlocked · locks in {} min", s.div_ceil(60)),
            Some(s) => format!("Unlocked · locks in {s} s"),
            None => "Unlocked".into(),
        }
    }

    // --- 1 · Home: the Logins and Pastes tabs ---------------------------------------------------

    /// Both tabs: header, the tab bar, search (Logins), the strips, the tab's list (scrolls), the
    /// status lines, the footer. Everything but the list has a fixed height, so the list takes
    /// whatever the panel's fixed height leaves.
    fn tabs(&self) -> Element<'_, Message> {
        let lock_btn: Element<'_, Message> = button(
            row![
                icons::icon(Icon::Lock, 14.0, color::text()),
                text("Lock").size(size::CAPTION).font(fonts::ui_medium())
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .height(28)
        .padding(Padding::from([0.0, 8.0]))
        .style(pvault_ui::style::button(ButtonKind::Ghost))
        .on_press(Message::Lock)
        .into();
        // D123: a sync that stopped is said here, as in the tray; else how long it stays open.
        let not_syncing = (self.status.sync).and_then(|s| s.problem_line(super::pastes::now_ms()));
        let (dot, line) = match not_syncing {
            Some(why) => (icons::glyph(Glyph::DotRing, 9.0, color::attention()), why),
            None => (
                icons::glyph(Glyph::Dot, 9.0, color::safe()),
                self.lock_line(),
            ),
        };
        let header = self.header_bar(dot, line, Some(lock_btn));
        let mut col = column![header, self.tab_bar()];
        let logins = self.view == View::Home;
        if logins {
            col = col.push(self.search_box());
        }
        if let Some(app) = self.waiting() {
            col = col.push(self.waiting_strip(app));
        }
        if !self.typed() {
            col = col.push(self.confirm_strip());
        } else if self.status.quick_unlock_pin_wanted
            && self.status.master_password_typed == Some(true)
        {
            // Only where the master password was typed: the daemon refuses others.
            col = col.push(self.pin_strip());
        }
        let middle = if logins {
            self.logins_list()
        } else {
            self.pastes_tab()
        };
        col = col.push(scrollable(middle).spacing(space::XS).height(Length::Fill));
        col = col.push(self.status_block());
        let footer = container(
            row![
                footer_button(
                    Icon::Generate,
                    "Generate",
                    "Ctrl+G",
                    Message::Act(Act::Generate)
                ),
                footer_button(Icon::Open, "Open app", "Ctrl+O", Message::OpenApp),
            ]
            .spacing(4),
        )
        .padding(6)
        .width(Length::Fill)
        .style(strip(color::surface()));
        col.push(ui::divider()).push(footer).into()
    }

    /// Logins | Pastes (the extension popup's split), with the keys that switch.
    fn tab_bar(&self) -> Element<'_, Message> {
        let tab = |label: &'static str, t: Tab| {
            (label, self.tab == t, Some(Message::Act(Act::ShowTab(t))))
        };
        container(
            row![
                ui::segmented([tab("Logins", Tab::Logins), tab("Pastes", Tab::Pastes)]),
                Space::new().width(Length::Fill),
                mono("Ctrl+1 · Ctrl+2", 11.0, color::text_muted()),
            ]
            .align_y(Alignment::Center),
        )
        .height(TAB_BAR)
        .width(Length::Fill)
        .padding(Padding::from([0.0, 10.0]))
        .align_y(Alignment::Center)
        .into()
    }

    fn search_box(&self) -> Element<'_, Message> {
        let n = self.items.len();
        container(
            container(
                row![
                    icons::icon(Icon::Search, 15.0, color::text_muted()),
                    text_input(
                        &format!("Search {n} item{}", if n == 1 { "" } else { "s" }),
                        self.search.query()
                    )
                    .id(SEARCH_ID)
                    .on_input(Message::Query)
                    .size(size::BODY)
                    .font(fonts::ui())
                    .padding(Padding::from([6.0, 0.0]))
                    .width(Length::Fill)
                    .style(bare_input),
                ]
                .spacing(space::S)
                .align_y(Alignment::Center),
            )
            .height(34)
            .padding(Padding::from([0.0, 8.0]))
            .align_y(Alignment::Center)
            .style(boxed(color::sunken(), color::accent())),
        )
        .padding(Padding {
            top: 8.0,
            right: 10.0,
            bottom: 6.0,
            left: 10.0,
        })
        .into()
    }

    /// The Logins tab's list: codes, then the recent items or the search results.
    fn logins_list(&self) -> Element<'_, Message> {
        let mut middle = column![];
        let codes = self.code_items();
        if !codes.is_empty() {
            middle = middle.push(section("ONE-TIME CODES"));
            let rows = codes.into_iter().map(|i| self.code_row(i));
            middle = middle.push(column(rows).spacing(1).padding(Padding::from([0.0, 6.0])));
        }
        let searching = !self.search.query().trim().is_empty();
        middle = middle.push(section(if searching { "RESULTS" } else { "RECENT" }));
        let rows = self.rows();
        if rows.is_empty() {
            let msg = if searching {
                format!(
                    "Nothing matches \u{201c}{}\u{201d}.",
                    ui::ellipsize(self.search.query().trim(), 24)
                )
            } else if self.items_loaded {
                "No items yet. Add them in the app.".to_owned()
            } else {
                "Loading…".to_owned()
            };
            middle = middle.push(container(ui::muted(msg)).padding(Padding::from([8.0, 14.0])));
        } else {
            let list = rows
                .into_iter()
                .enumerate()
                .map(|(i, it)| self.recent_row(i, it));
            middle = middle.push(column(list).spacing(1).padding(Padding {
                top: 0.0,
                right: 6.0,
                bottom: 6.0,
                left: 6.0,
            }));
        }
        middle.into()
    }

    fn waiting_strip(&self, app: String) -> Element<'_, Message> {
        container(
            container(
                row![
                    icons::icon(Icon::SecurityKey, 14.0, color::text()),
                    container(
                        text(format!(
                            "{} is waiting for a touch",
                            ui::ellipsize(&app, APP_CHARS)
                        ))
                        .size(size::SMALL)
                        .wrapping(Wrapping::None)
                    )
                    .width(Length::Fill)
                    .clip(true),
                    ui::link("Show", Some(Message::ShowPrompt)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .height(38)
            .padding(Padding::from([0.0, 4.0]))
            .padding(Padding {
                top: 0.0,
                right: 2.0,
                bottom: 0.0,
                left: 10.0,
            })
            .align_y(Alignment::Center)
            .style(boxed(color::touch_panel(), color::accent())),
        )
        .padding(Padding::from([4.0, 10.0]))
        .into()
    }

    /// Unlocked, but nobody typed the factor since the last lock (the prompt window unlocked):
    /// each copy asks for a touch until the PIN or master password is confirmed here.
    fn confirm_strip(&self) -> Element<'_, Message> {
        container(
            container(
                row![
                    icons::glyph(Glyph::Info, 14.0, color::text_muted()),
                    container(
                        text("Copies ask for a key touch.")
                            .size(size::SMALL)
                            .wrapping(Wrapping::None)
                    )
                    .width(Length::Fill)
                    .clip(true),
                    ui::link("Confirm it's you", Some(Message::ConfirmView)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .height(38)
            .padding(Padding {
                top: 0.0,
                right: 2.0,
                bottom: 0.0,
                left: 10.0,
            })
            .align_y(Alignment::Center)
            .style(boxed(color::surface(), color::border())),
        )
        .padding(Padding::from([4.0, 10.0]))
        .into()
    }

    /// Quick unlock is on but has no PIN for this boot (the PIN was skipped at the master-password
    /// unlock): set it here, PIN only.
    fn pin_strip(&self) -> Element<'_, Message> {
        container(
            container(
                row![
                    icons::glyph(Glyph::Triangle, 12.0, color::attention()),
                    container(
                        text("Quick unlock is off until you enter your PIN.")
                            .size(size::SMALL)
                            .wrapping(Wrapping::None)
                    )
                    .width(Length::Fill)
                    .clip(true),
                    ui::link("Set PIN", Some(Message::SetPinView)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .height(38)
            .padding(Padding {
                top: 0.0,
                right: 2.0,
                bottom: 0.0,
                left: 10.0,
            })
            .align_y(Alignment::Center)
            .style(boxed(color::attention_bg(), color::attention_border())),
        )
        .padding(Padding::from([4.0, 10.0]))
        .into()
    }

    /// The Pastes tab (D72, paste.md §8.3): "Send clipboard" with its lifetime, then the newest
    /// pastes with Copy. Summaries only: a Secret paste is "Secret paste", never a preview; what
    /// the panel may not do (reveal, pin, delete, files) points at the app.
    fn pastes_tab(&self) -> Element<'_, Message> {
        use pvault_native::ipc::PasteServiceState as S;
        let state = match self.paste_state {
            _ if self.shows_pastes() => None,
            _ if self.paste_failed => Some((Tone::Attention, "Pastes aren't available here.")),
            None | Some(S::Starting) => Some((Tone::Info, "Loading…")),
            Some(S::Off) => Some((Tone::Info, "Paste is off while the vault is locked.")),
            Some(S::Unavailable) => Some((
                Tone::Attention,
                "Can't reach the server. Pastes come back when it answers.",
            )),
            Some(S::NeedsReset) => Some((
                Tone::Attention,
                "Pastes need a reset. Open the app to reset them.",
            )),
            Some(S::RollbackDetected) => Some((
                Tone::Danger,
                "The server sent an older paste key. Pastes are off; see the app.",
            )),
            Some(S::Unknown | S::Ready) => Some((Tone::Attention, "Pastes aren't available here.")),
        };
        if let Some((tone, msg)) = state {
            let fg = match tone {
                Tone::Danger => color::danger(),
                Tone::Attention => color::attention(),
                _ => color::text_muted(),
            };
            return container(text(msg).size(size::SMALL).color(fg))
                .padding(Padding::from([12.0, 14.0]))
                .width(Length::Fill)
                .into();
        }
        column![
            section("SEND"),
            self.send_block(),
            section("NEWEST PASTES"),
            self.paste_list(),
            container(ui::caption(
                "Reveal, pin, delete and files: in the app (Ctrl+O)."
            ))
            .padding(Padding {
                top: 2.0,
                right: 14.0,
                bottom: 10.0,
                left: 14.0,
            }),
        ]
        .into()
    }

    /// "Send clipboard" and "Keep" (two lines: 360 px don't fit the button and the seven
    /// lifetimes side by side).
    fn send_block(&self) -> Element<'_, Message> {
        use pvault_native::ipc::PasteLifetime as L;
        let idle = !self.busy;
        let lifetimes = [
            ("Default", None),
            ("10m", Some(L::TenMinutes)),
            ("1h", Some(L::OneHour)),
            ("1d", Some(L::OneDay)),
            ("7d", Some(L::SevenDays)),
            ("30d", Some(L::ThirtyDays)),
            ("∞", Some(L::Never)),
        ];
        let send = row![
            ui::button(
                "Send clipboard",
                ButtonKind::Secondary,
                ButtonSize::Compact,
                None,
                idle.then_some(Message::SendClipboard)
            ),
            Space::new().width(Length::Fill),
            ui::caption("to your devices"),
        ]
        .align_y(Alignment::Center);
        let keep = row![
            ui::caption("Keep"),
            // D90: only what the server's cap allows ("∞" only without a cap).
            pvault_ui::blocks::segmented_compact(
                lifetimes
                    .into_iter()
                    .filter(|(_, l)| l.is_none_or(|l| l.allowed_under(self.paste_cap)))
                    .map(|(label, l)| {
                        (
                            label,
                            self.send_lifetime == l,
                            Some(Message::SendLifetime(l)),
                        )
                    }),
            ),
        ]
        .spacing(space::S)
        .align_y(Alignment::Center);
        container(column![send, keep].spacing(4))
            .padding(Padding::from([0.0, 12.0]))
            .height(70)
            .into()
    }

    /// The newest pastes; ↑↓ select, Enter (or the Copy button) asks the daemon to copy.
    fn paste_list(&self) -> Element<'_, Message> {
        let rows = self.paste_rows();
        if rows.is_empty() {
            return container(ui::muted("No pastes yet."))
                .padding(Padding::from([8.0, 14.0]))
                .into();
        }
        let idle = !self.busy;
        let now = super::pastes::now_ms();
        let list = rows.iter().enumerate().map(|(idx, e)| {
            let selected = idx == self.paste_sel;
            let muted = if selected {
                color::on_selection_muted()
            } else {
                color::text_muted()
            };
            let secret = e.secret == Some(true);
            let label = super::pastes::row_label(e);
            let lines = column![
                text(ui::ellipsize(&label, TITLE_CHARS).into_owned())
                    .size(size::BODY)
                    .line_height(iced::Pixels(18.0))
                    .wrapping(Wrapping::None)
                    .color(if secret && !selected {
                        color::text_muted()
                    } else if selected {
                        color::on_selection_or(color::text())
                    } else {
                        color::text()
                    }),
                mono(
                    ui::ellipsize(&super::pastes::row_meta(e, now), HOST_CHARS).into_owned(),
                    11.0,
                    muted
                ),
            ];
            // What it is (the Copy button is the action): Secret, a file or image, a text.
            let kind = if secret {
                Icon::Lock
            } else if matches!(
                e.kind,
                Some(pvault_native::ipc::PasteKind::File | pvault_native::ipc::PasteKind::Image)
            ) {
                Icon::Attach
            } else {
                Icon::Note
            };
            let mut r = row![
                icons::icon(kind, 16.0, muted),
                container(lines).width(Length::Fill).clip(true),
            ]
            .spacing(10)
            .align_y(Alignment::Center);
            if super::pastes::copyable(e) {
                r = r.push(small_icon_on(
                    Icon::Copy,
                    idle.then(|| Message::PasteCopy(e.id.clone())),
                    selected,
                    selected,
                ));
            }
            button(r)
                .height(40)
                .width(Length::Fill)
                .padding(Padding {
                    top: 0.0,
                    right: 4.0,
                    bottom: 0.0,
                    left: 8.0,
                })
                .style(pvault_ui::style::list_row(selected))
                .on_press(Message::PasteSelect(idx))
                .into()
        });
        column(list.collect::<Vec<Element<'_, Message>>>())
            .spacing(1)
            .padding(Padding {
                top: 0.0,
                right: 6.0,
                bottom: 6.0,
                left: 6.0,
            })
            .into()
    }

    fn code_row<'a>(&'a self, i: &'a ItemSummary) -> Element<'a, Message> {
        let code: Element<'a, Message> = match self.codes.get(&i.id) {
            Some(code) => {
                let left = code.left();
                let low = left <= ui::COUNTDOWN_ATTENTION_SECS;
                let fg = if low {
                    color::attention()
                } else {
                    color::text()
                };
                row![
                    text(ui::group_code(&code.code))
                        .size(15)
                        .font(fonts::mono_medium())
                        .shaping(fonts::MONO_SHAPING)
                        .wrapping(Wrapping::None)
                        .color(fg),
                    icons::ring(
                        left as f32 / code.period as f32,
                        14.0,
                        2.5,
                        fg,
                        color::border()
                    ),
                ]
                .spacing(10)
                .align_y(Alignment::Center)
                .into()
            }
            // Not fetched: a sensitive item asks again (D24); otherwise copies (and codes) ask for
            // a touch until confirmed.
            None => row![
                mono("••• •••", 15.0, color::text_muted()),
                if i.sensitive {
                    icons::icon(Icon::Lock, 14.0, color::text_muted())
                } else if self.typed() {
                    Space::new().width(0).into()
                } else {
                    pvault_ui::widget::kbd("touch")
                },
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .into(),
        };
        button(
            row![
                self.tile(i, 20.0),
                container(
                    text(ui::ellipsize(&c(&i.title), TITLE_CHARS).into_owned())
                        .size(size::BODY)
                        .wrapping(Wrapping::None)
                )
                .width(Length::Fill)
                .clip(true),
                code,
            ]
            .spacing(10)
            .align_y(Alignment::Center),
        )
        .height(38)
        .width(Length::Fill)
        .padding(Padding::from([0.0, 8.0]))
        .style(pvault_ui::style::list_row(false))
        .on_press(Message::CopyItem(i.id.clone(), CopyWhat::Otp))
        .into()
    }

    fn recent_row<'a>(&'a self, idx: usize, i: &'a ItemSummary) -> Element<'a, Message> {
        let selected = idx == self.sel;
        // Secondary text and icons on the selection fill (Signal: dark on orange).
        let muted = if selected {
            color::on_selection_muted()
        } else {
            color::text_muted()
        };
        let lines = column![
            text(ui::ellipsize(&c(&i.title), TITLE_CHARS).into_owned())
                .size(size::BODY)
                .line_height(iced::Pixels(18.0))
                .wrapping(Wrapping::None),
            mono(
                ui::ellipsize(&row_subtitle(i), HOST_CHARS).into_owned(),
                11.0,
                muted
            ),
        ];
        let mut r = row![
            self.tile(i, 20.0),
            container(lines).width(Length::Fill).clip(true)
        ]
        .spacing(10)
        .align_y(Alignment::Center);
        if selected {
            r = r.push(
                row![
                    small_icon_on(
                        Icon::Identity,
                        Some(Message::CopyItem(i.id.clone(), CopyWhat::Username)),
                        false,
                        true
                    ),
                    small_icon(
                        Icon::Copy,
                        Some(Message::CopyItem(i.id.clone(), CopyWhat::Password)),
                        true
                    ),
                    small_icon_on(
                        Icon::ChevronRight,
                        Some(Message::PeekItem(i.id.clone())),
                        false,
                        true
                    ),
                ]
                .spacing(2),
            );
        }
        if i.sensitive {
            r = r.push(icons::icon(Icon::Lock, 14.0, muted));
        }
        button(r)
            .height(40)
            .width(Length::Fill)
            .padding(Padding {
                top: 0.0,
                right: 4.0,
                bottom: 0.0,
                left: 8.0,
            })
            .style(pvault_ui::style::list_row(selected))
            .on_press(if selected {
                Message::PeekItem(i.id.clone())
            } else {
                Message::Select(idx)
            })
            .into()
    }

    /// The line under the content: a prompt for this panel's own request, a note, the clipboard.
    fn status_block(&self) -> Element<'_, Message> {
        let mut col = column![];
        match &self.prompt {
            Some(OwnPrompt::Touch(_)) => {
                col = col.push(
                    container(
                        row![
                            ui::touch_ring(36.0, true),
                            column![
                                text("Touch your security key")
                                    .size(size::BODY)
                                    .font(fonts::ui_bold()),
                                ui::caption("The prompt window shows what it approves."),
                            ]
                            .spacing(2)
                            .width(Length::Fill),
                        ]
                        .spacing(space::M)
                        .align_y(Alignment::Center),
                    )
                    .padding(Padding::from([8.0, 12.0]))
                    .width(Length::Fill)
                    .style(strip(color::touch_panel())),
                );
            }
            Some(OwnPrompt::Elsewhere(_)) => {
                col = col.push(
                    container(ui::small("Answer in the Password Vault prompt window."))
                        .padding(Padding::from([8.0, 12.0]))
                        .width(Length::Fill)
                        .style(strip(color::touch_panel())),
                );
            }
            Some(OwnPrompt::Reauth { title, .. }) => {
                let field = ui::secret_input("Master password", &self.reauth, false)
                    .id(REAUTH_ID)
                    .on_input(Message::ReauthInput)
                    .on_submit(Message::Typed(Act::SubmitReauth));
                col = col.push(
                    container(
                        column![
                            text(format!(
                                "\u{201c}{}\u{201d} asks again: master password",
                                ui::ellipsize(title, 24)
                            ))
                            .size(size::SMALL)
                            .font(fonts::ui_medium()),
                            field,
                            row![
                                ui::caption("Enter to copy · Esc to cancel").width(Length::Fill),
                                ui::link("Cancel", Some(Message::Act(Act::CancelReauth))),
                            ]
                            .align_y(Alignment::Center),
                        ]
                        .spacing(6),
                    )
                    .padding(Padding::from([8.0, 12.0]))
                    .width(Length::Fill)
                    .style(strip(color::touch_panel())),
                );
            }
            None => {}
        }
        if let Some((tone, msg)) = &self.note {
            let fg = match tone {
                Tone::Danger => color::danger(),
                Tone::Attention => color::attention(),
                _ => color::text_muted(),
            };
            col = col.push(
                container(
                    text(ui::ellipsize(msg, 52).into_owned())
                        .size(size::CAPTION)
                        .wrapping(Wrapping::None)
                        .color(fg),
                )
                .height(30)
                .padding(Padding::from([0.0, 14.0]))
                .align_y(Alignment::Center),
            );
        }
        if let Some(clip) = &self.clip {
            col = col.push(ui::divider()).push(clip_bar(clip));
        }
        col.into()
    }

    // --- 2 · Peek ------------------------------------------------------------------------------

    fn peek<'a>(&'a self, id: &'a str) -> Element<'a, Message> {
        let Some(i) = self.item(id) else {
            return column![self.header_bar(
                Space::new().into(),
                "This item is gone.".into(),
                None
            ),]
            .into();
        };
        let host = i.urls.first().map(|u| c(&host_of(u))).unwrap_or_default();
        // Back: there is no left chevron in the icon set, so it is an arrow glyph.
        let mut head = row![
            button(text("←").size(16).font(fonts::mono_medium()))
                .width(28)
                .height(28)
                .padding(Padding::from([2.0, 8.0]))
                .style(pvault_ui::style::icon_button(false))
                .on_press(Message::Act(Act::Back)),
            self.tile(i, 28.0),
            container(
                column![
                    text(ui::ellipsize(&c(&i.title), 24).into_owned())
                        .size(15)
                        .font(fonts::ui_bold())
                        .wrapping(Wrapping::None),
                    mono(
                        ui::ellipsize(&host, 32).into_owned(),
                        11.0,
                        color::text_muted()
                    ),
                ]
                .spacing(1)
            )
            .width(Length::Fill)
            .clip(true),
        ]
        .spacing(10)
        .align_y(Alignment::Center);
        if i.needs_rotation {
            head = head.push(ui::tag(Tone::Attention, "Rotate"));
        }
        let header = column![
            container(head)
                .height(52)
                .padding(Padding {
                    top: 0.0,
                    right: 12.0,
                    bottom: 0.0,
                    left: 6.0,
                })
                .align_y(Alignment::Center)
                .style(strip(color::surface())),
            ui::divider(),
        ];
        let copied = |w: CopyWhat| {
            self.clip
                .as_ref()
                .and_then(|c| c.from.as_ref())
                .is_some_and(|(cid, cw)| cid == id && *cw == w)
        };
        let user = i.subtitle.as_deref().map(c).unwrap_or_default();
        let mut rows = column![].spacing(2).padding(6);
        if !user.is_empty() {
            rows = rows.push(peek_row(
                "Username",
                copied(CopyWhat::Username),
                mono(ui::ellipsize(&user, 34).into_owned(), 15.0, color::text()).into(),
                "Ctrl+B",
                Message::CopyItem(id.to_owned(), CopyWhat::Username),
            ));
        }
        if i.kind == "login" {
            let label = if i.sensitive {
                "Password · asks again"
            } else {
                "Password"
            };
            rows = rows.push(peek_row(
                label,
                copied(CopyWhat::Password),
                ui::masked(15.0).into(),
                "Enter",
                Message::CopyItem(id.to_owned(), CopyWhat::Password),
            ));
        }
        if i.otp_kind.as_deref() == Some("totp") {
            let value: Element<'_, Message> = match self.codes.get(id) {
                Some(code) => {
                    let left = code.left();
                    let low = left <= ui::COUNTDOWN_ATTENTION_SECS;
                    let fg = if low {
                        color::attention()
                    } else {
                        color::text()
                    };
                    row![
                        text(ui::group_code(&code.code))
                            .size(18)
                            .font(fonts::mono_medium())
                            .shaping(fonts::MONO_SHAPING)
                            .color(fg),
                        icons::ring(
                            left as f32 / code.period as f32,
                            14.0,
                            2.5,
                            fg,
                            color::border()
                        ),
                        mono(format!("{left} s"), 12.0, color::text_muted()),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .into()
                }
                None => mono("••• •••", 18.0, color::text_muted()).into(),
            };
            rows = rows.push(peek_row(
                "One-time code",
                copied(CopyWhat::Otp),
                value,
                "Ctrl+T",
                Message::CopyItem(id.to_owned(), CopyWhat::Otp),
            ));
        }
        if let Some(url) = i.urls.first() {
            rows = rows.push(peek_row(
                "Website · copies it",
                false,
                mono(ui::ellipsize(&c(url), 34).into_owned(), 13.0, color::text()).into(),
                "Ctrl+O",
                Message::Act(Act::Open),
            ));
        }
        column![
            header,
            scrollable(column![
                rows,
                container(ui::caption(
                    "No reveal here. To see the password, open it in the app."
                ))
                .padding(Padding {
                    top: 2.0,
                    right: 14.0,
                    bottom: 10.0,
                    left: 14.0,
                }),
            ])
            .spacing(space::XS)
            .height(Length::Fill),
            self.status_block(),
        ]
        .into()
    }

    // --- 3 · Generate --------------------------------------------------------------------------

    fn generator(&self) -> Element<'_, Message> {
        let g = &self.pwgen;
        let back = button(text("←").size(16).font(fonts::mono_medium()))
            .width(28)
            .height(28)
            .padding(Padding::from([2.0, 8.0]))
            .style(pvault_ui::style::icon_button(false))
            .on_press(Message::Act(Act::Back));
        let header = column![
            container(
                row![back, text("Generate").size(15).font(fonts::ui_bold())]
                    .spacing(10)
                    .align_y(Alignment::Center)
            )
            .height(44)
            .width(Length::Fill)
            .padding(Padding::from([0.0, 6.0]))
            .align_y(Alignment::Center)
            .style(strip(color::surface())),
            ui::divider(),
        ];
        let modes = ui::segmented([
            (
                "Random",
                g.mode == GenMode::Random,
                Some(Message::GenMode(GenMode::Random)),
            ),
            (
                "Passphrase",
                g.mode == GenMode::Passphrase,
                Some(Message::GenMode(GenMode::Passphrase)),
            ),
        ]);
        let value: Element<'_, Message> = match &g.value {
            Some(v) => ui::secret_text(v, 17.0),
            None => mono("…", 17.0, color::text_muted()).into(),
        };
        let value = container(value)
            .width(Length::Fill)
            .padding(Padding::from([8.0, 12.0]))
            .style(boxed(color::sunken(), color::border()));
        #[allow(clippy::type_complexity)]
        let (label, n, range, on): (&str, u32, (u32, u32), fn(u32) -> Message) = match g.mode {
            GenMode::Random => (
                "Length",
                g.length,
                (MIN_UI_LENGTH, MAX_UI_LENGTH),
                Message::GenLength,
            ),
            GenMode::Passphrase => (
                "Words",
                g.words,
                (MIN_WORDS, MAX_PASSPHRASE_WORDS as u32),
                Message::GenWords,
            ),
        };
        let length = column![
            row![
                ui::small(label).width(Length::Fill),
                mono(n.to_string(), 13.0, color::text())
            ],
            slider(range.0..=range.1, n, on),
        ]
        .spacing(8);
        let mut body = column![modes, value, length]
            .spacing(14)
            .padding(Padding::from([14.0, 12.0]));
        if g.mode == GenMode::Random {
            body = body.push(
                row![
                    ui::toggle("Digits", g.digits, Some(Message::GenDigits(!g.digits))),
                    ui::toggle("Symbols", g.symbols, Some(Message::GenSymbols(!g.symbols))),
                ]
                .spacing(20),
            );
        }
        let bits = g.bits();
        let (tone, _) = if bits >= 80.0 {
            (Tone::Safe, ())
        } else if bits >= 64.0 {
            (Tone::Attention, ())
        } else {
            (Tone::Danger, ())
        };
        body = body.push(
            row![
                icons::glyph(tone.glyph(), 13.0, tone.color()),
                mono(format!("≈ {bits:.0} bits"), 13.0, tone.color()),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
        let again = if g.busy {
            ui::button_busy("Again", ButtonKind::Secondary, ButtonSize::Regular, 0.0)
        } else {
            ui::button(
                "Again",
                ButtonKind::Secondary,
                ButtonSize::Regular,
                Some("Ctrl+G"),
                Some(Message::Act(Act::Generate)),
            )
        };
        let footer = container(
            row![
                again,
                Space::new().width(Length::Fill),
                ui::button(
                    "Copy",
                    ButtonKind::Primary,
                    ButtonSize::Regular,
                    Some("Enter"),
                    g.value.as_ref().map(|_| Message::Act(Act::CopyGenerated)),
                ),
            ]
            .align_y(Alignment::Center),
        )
        .padding(Padding::from([10.0, 12.0]))
        .width(Length::Fill)
        .style(strip(color::surface()));
        column![
            header,
            scrollable(body).spacing(space::XS).height(Length::Fill),
            self.status_block(),
            ui::divider(),
            footer,
        ]
        .into()
    }

    // --- 4 · Locked / Confirm ------------------------------------------------------------------

    fn unlock_view(&self) -> Element<'_, Message> {
        let confirm = self.view == View::Confirm;
        let reachable = self.status.server_reachable != Some(false);
        let conn: Element<'_, Message> = row![
            icons::glyph(
                if reachable {
                    Glyph::Dot
                } else {
                    Glyph::DotSquare
                },
                8.0,
                if reachable {
                    color::safe()
                } else {
                    color::danger()
                }
            ),
            text(if reachable {
                "Connected"
            } else {
                "Unreachable"
            })
            .size(size::CAPTION)
            .color(color::text_muted()),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .into();
        let header = if confirm {
            self.header_bar(
                icons::glyph(Glyph::Dot, 9.0, color::safe()),
                "Unlocked · confirm it's you".into(),
                Some(ui::link("Back", Some(Message::Act(Act::Back))).into()),
            )
        } else {
            self.header_bar(
                icons::icon(Icon::Lock, 12.0, color::text_muted()),
                if self.status.keyring_open {
                    "Vault locked · keyring open".to_owned()
                } else {
                    format!("Locked · {}", reason_text(self.status.lock_reason))
                },
                Some(conn),
            )
        };
        let disabled = self.unreachable() || self.unlocking;
        let label = if self.use_mp {
            "Master password"
        } else {
            "Quick-unlock PIN"
        };
        let mut field =
            ui::secret_input("", &self.unlock, self.unlock_error.is_some()).id(UNLOCK_ID);
        if !disabled {
            field = field
                .on_input(Message::UnlockInput)
                .on_submit(Message::Typed(Act::Submit));
        }
        let mut body = column![
            text(if confirm {
                "Confirm it's you to copy without a key touch"
            } else {
                "Unlock to use your vault"
            })
            .size(15)
            .font(fonts::ui_bold()),
        ]
        .spacing(14);
        if self.status.keyring_open && !confirm {
            // D63: apps still read the Keyring; Lock closes it.
            body = body.push(ui::banner(
                Tone::Info,
                "",
                "Apps can still read the Keyring until reboot.",
                Some(
                    ui::button(
                        "Lock",
                        ButtonKind::Secondary,
                        ButtonSize::Small,
                        None,
                        Some(Message::Lock),
                    )
                    .into(),
                ),
            ));
        }
        if self.unreachable() {
            body = body.push(
                container(
                    column![
                        row![
                            icons::glyph(Glyph::DotSquare, 13.0, color::danger()),
                            text("Can't unlock: server unreachable")
                                .size(size::SMALL)
                                .font(fonts::ui_bold())
                                .color(color::danger()),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                        ui::caption("Check Tailscale and the server.").color(color::text()),
                        ui::banner_link("Try again", Tone::Danger, Some(Message::TryAgain)),
                    ]
                    .spacing(4),
                )
                .padding(Padding::from([10.0, 14.0]))
                .width(Length::Fill)
                .style(boxed(color::danger_bg(), color::danger_border())),
            );
        }
        let quick = self.offers_quick_pin();
        // With the PIN field below, a PIN-length error shows there, not under the password.
        let pin_error = quick
            && self
                .unlock_error
                .as_deref()
                .is_some_and(|e| e.starts_with("The quick-unlock PIN"));
        body = body.push(ui::field(
            label,
            field,
            if pin_error {
                None
            } else {
                self.unlock_error.as_deref()
            },
        ));
        if quick {
            let mut q = ui::secret_input("", &self.quick_pin, pin_error).id(QUICK_PIN_ID);
            if !disabled {
                q = q
                    .on_input(Message::QuickPinInput)
                    .on_submit(Message::Typed(Act::Submit));
            }
            body = body.push(
                column![
                    ui::field(
                        if self.status.quick_unlock_survives_restart {
                            "Quick-unlock PIN (no master password until it\u{2019}s due)"
                        } else {
                            "Quick-unlock PIN (no master password until reboot)"
                        },
                        q,
                        if pin_error {
                            self.unlock_error.as_deref()
                        } else {
                            None
                        },
                    ),
                    ui::caption("Optional, at least 4 characters. Leave it empty to skip."),
                ]
                .spacing(4),
            );
        }
        let switch_label = if self.use_mp {
            "Use the PIN"
        } else {
            "Use master password"
        };
        let switch: Element<'_, Message> = if self.use_mp && !self.pin_allowed() {
            Space::new().width(Length::Fill).into()
        } else {
            container(ui::link(
                switch_label,
                Some(Message::Act(Act::ToggleMethod)),
            ))
            .width(Length::Fill)
            .into()
        };
        let go = if self.unlocking {
            ui::button_busy(
                if confirm { "Checking" } else { "Unlocking" },
                ButtonKind::Primary,
                ButtonSize::Regular,
                0.0,
            )
        } else {
            ui::button(
                if confirm { "Confirm" } else { "Unlock" },
                ButtonKind::Primary,
                ButtonSize::Regular,
                Some("Enter"),
                (!disabled && !self.unlock.is_empty()).then_some(Message::Act(Act::Submit)),
            )
        };
        body = body.push(row![switch, go].align_y(Alignment::Center));
        let note = if confirm {
            "Your PIN or master password counts until the vault locks. Without it, each copy asks for a key touch."
        } else {
            "Item names aren't shown while locked: they're encrypted too."
        };
        column![
            header,
            container(body).padding(Padding::from([16.0, 14.0])),
            Space::new().height(Length::Fill),
            ui::divider(),
            container(ui::caption(note)).padding(Padding::from([10.0, 14.0])),
        ]
        .into()
    }
}

impl Panel {
    // --- 4b · Set PIN for this boot -------------------------------------------------------------

    /// Quick unlock is on but has no PIN since the reboot: the PIN only (the master password was
    /// typed for this unlock).
    fn set_pin_view(&self) -> Element<'_, Message> {
        let header = self.header_bar(
            icons::glyph(Glyph::Dot, 9.0, color::safe()),
            "Unlocked · set PIN for this boot".into(),
            Some(ui::link("Back", Some(Message::Act(Act::Back))).into()),
        );
        let mut field =
            ui::secret_input("", &self.quick_pin, self.unlock_error.is_some()).id(UNLOCK_ID);
        if !self.unlocking {
            field = field
                .on_input(Message::QuickPinInput)
                .on_submit(Message::Typed(Act::Submit));
        }
        let go = if self.unlocking {
            ui::button_busy("Sealing", ButtonKind::Primary, ButtonSize::Regular, 0.0)
        } else {
            ui::button(
                "Set PIN",
                ButtonKind::Primary,
                ButtonSize::Regular,
                Some("Enter"),
                (!self.quick_pin.is_empty()).then_some(Message::Act(Act::Submit)),
            )
        };
        let body = column![
            text("Quick unlock is off until you enter your PIN")
                .size(15)
                .font(fonts::ui_bold()),
            ui::field(
                "Quick-unlock PIN (at least 4 characters)",
                field,
                self.unlock_error.as_deref()
            ),
            row![Space::new().width(Length::Fill), go].align_y(Alignment::Center),
        ]
        .spacing(14);
        column![
            header,
            container(body).padding(Padding::from([16.0, 14.0])),
            Space::new().height(Length::Fill),
            ui::divider(),
            container(ui::caption(
                "No master password here: you typed it for this unlock. Each restart asks for \
                 the master password and the PIN again."
            ))
            .padding(Padding::from([10.0, 14.0])),
        ]
        .into()
    }
}

fn section<'a>(label: &str) -> Element<'a, Message> {
    container(ui::section_label(label))
        .padding(Padding {
            top: 10.0,
            right: 12.0,
            bottom: 4.0,
            left: 12.0,
        })
        .into()
}

impl Panel {
    /// An item's tile in a list row or the peek header: its icon, else the letter avatar. Never
    /// in a prompt (the panel's unlock, PIN and re-auth views show no item tile).
    fn tile<'a>(&self, i: &ItemSummary, px: f32) -> Element<'a, Message> {
        pvault_ui::item_icon::item_tile(&i.title, px, self.icons.get(&i.id))
    }
}

fn footer_button<'a>(ic: Icon, label: &'a str, key: &'a str, on: Message) -> Element<'a, Message> {
    button(
        container(
            row![
                icons::icon(ic, 14.0, color::text()),
                text(label).size(size::SMALL).font(fonts::ui_medium()),
                mono(key, 11.0, color::text_muted()),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .center_x(Length::Fill)
        .center_y(Length::Fill),
    )
    .width(Length::Fill)
    .height(32)
    .padding(0)
    .style(pvault_ui::style::button(ButtonKind::Ghost))
    .on_press(on)
    .into()
}

/// A peek row: label (or "<label> copied" in green), the value, the key chip; the whole row copies.
fn peek_row<'a>(
    label: &'a str,
    copied: bool,
    value: Element<'a, Message>,
    key: &'a str,
    on: Message,
) -> Element<'a, Message> {
    let head: Element<'a, Message> = if copied {
        row![
            icons::glyph(Glyph::Safe, 11.0, color::safe()),
            text(format!(
                "{} copied",
                label.split(" ·").next().unwrap_or(label)
            ))
            .size(size::CAPTION)
            .color(color::safe()),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .into()
    } else {
        text(label)
            .size(size::CAPTION)
            .color(color::text_muted())
            .into()
    };
    button(
        row![
            container(column![head, value].spacing(2))
                .width(Length::Fill)
                .clip(true),
            ui::kbd(key),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .width(Length::Fill)
    .padding(Padding::from([6.0, 8.0]))
    .style(pvault_ui::style::list_row(copied))
    .on_press(on)
    .into()
}

fn clip_bar(clip: &Clip) -> Element<'_, Message> {
    let left = clip.left();
    container(
        row![
            icons::ring(
                left as f32 / clip.total.max(1) as f32,
                12.0,
                3.0,
                color::text_muted(),
                color::border()
            ),
            container(
                text(format!("{} · clears in {left} s", clip.label))
                    .size(size::CAPTION)
                    .wrapping(Wrapping::None)
                    .color(color::text_muted())
            )
            .width(Length::Fill)
            .clip(true),
            ui::link("Clear now", Some(Message::ClearNow)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .height(40)
    .width(Length::Fill)
    .padding(Padding {
        top: 0.0,
        right: 6.0,
        bottom: 0.0,
        left: 12.0,
    })
    .align_y(Alignment::Center)
    .style(strip(color::surface()))
    .into()
}

fn bare_input(_: &iced::Theme, _: text_input::Status) -> text_input::Style {
    text_input::Style {
        background: Color::TRANSPARENT.into(),
        border: Border::default(),
        icon: color::text_muted(),
        placeholder: color::text_muted(),
        value: color::text(),
        selection: color::highlight(),
    }
}
