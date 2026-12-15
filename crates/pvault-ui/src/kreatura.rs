//! The Kreatura look that isn't a colour token (`docs/KREATURA-THEME-HANDOFF.md`, "The Kreatura
//! look"): square corners, the dashed focus ring and cut paper. Fonts and titles are in
//! [`crate::fonts`]. In graphite and Signal everything here draws nothing of its own, so those
//! themes look exactly as before.
//!
//! * **Radius**: [`corner`] is the one seam every border radius goes through
//!   ([`crate::style::border`]): in Kreatura a radius of 8 px or less is 0; 10 px or more and
//!   circles ([`crate::style::circle`]) are kept.
//! * **Focus ring**: iced borders can't be dashed or drawn outside a control, so [`FocusRing`]
//!   wraps the control and draws a 3 px dashed accent ring 3 px outside its bounds (quads, over
//!   whatever is around it; the layout doesn't change). [`focus_frame`] finds out by itself
//!   whether the input inside has the keyboard focus; [`focus_ring`] is told.
//! * **Cut paper**: iced has no clip paths, so [`CutPaper`] draws the solid cream fill itself, as
//!   the polygon [`CUT`] of its box (a canvas path behind the content), and the wrapped widget
//!   draws no fill of its own in Kreatura. Layout and hit areas are the wrapped widget's.

use iced::advanced::layout::{self, Layout};
use iced::advanced::renderer::{self, Quad};
use iced::advanced::widget::operation::{Focusable, Operation};
use iced::advanced::widget::{Id, Tree, Widget, tree};
use iced::advanced::{Clipboard, Shell, mouse, overlay};
use iced::widget::button::Status;
use iced::widget::canvas::{Frame, Path};
use iced::{Border, Color, Element, Event, Length, Point, Rectangle, Shadow, Size, Vector, touch};

use crate::style::{self, ButtonKind};
use crate::tokens::color::{self, Theme, current_theme};

/// Whether the view is built (or drawn) in Kreatura.
pub fn active() -> bool {
    current_theme() == Theme::Kreatura
}

// --- radius --------------------------------------------------------------------------------------

/// The largest radius Kreatura squares off.
pub const SQUARE_UP_TO: f32 = 8.0;

/// A corner radius `r` as `theme` draws it: Kreatura turns every radius of 8 px or less into 0
/// and keeps 10 px or more (toggle tracks); graphite and Signal keep `r`.
pub fn corner_for(theme: Theme, r: f32) -> f32 {
    if theme == Theme::Kreatura && r <= SQUARE_UP_TO {
        0.0
    } else {
        r
    }
}

/// [`corner_for`] in the current theme.
pub fn corner(r: f32) -> f32 {
    corner_for(current_theme(), r)
}

// --- focus ring ----------------------------------------------------------------------------------

/// The ring's width.
pub const RING_WIDTH: f32 = 3.0;
/// The gap between the control and the ring.
pub const RING_OFFSET: f32 = 3.0;
/// The length of one dash.
pub const DASH: f32 = 3.0 * RING_WIDTH;
/// The nominal gap between dashes (stretched a little so each side starts and ends on a dash).
pub const GAP: f32 = 2.0 * RING_WIDTH;

/// The dashes of a `width` px ring whose **outer** edge is `outer`: one quad per dash, each side
/// starting and ending on a dash so the corners are closed.
pub fn dashes(outer: Rectangle, width: f32) -> Vec<Rectangle> {
    // `along` dashes on a run of `len` px from `start`.
    fn run(len: f32) -> Vec<(f32, f32)> {
        if len <= DASH * 2.0 + GAP {
            return vec![(0.0, len)];
        }
        let n = ((len + GAP) / (DASH + GAP)).round().max(2.0);
        let gap = (len - n * DASH) / (n - 1.0);
        (0..n as usize)
            .map(|i| (i as f32 * (DASH + gap), DASH))
            .collect()
    }
    let mut out = Vec::new();
    for (at, len) in run(outer.width) {
        for y in [outer.y, outer.y + outer.height - width] {
            out.push(Rectangle::new(
                Point::new(outer.x + at, y),
                Size::new(len, width),
            ));
        }
    }
    // The sides run between the top and bottom strokes.
    let side = (outer.height - 2.0 * width).max(0.0);
    if side > 0.0 {
        let segments = run(outer.height);
        for (at, len) in segments {
            // Clip each vertical dash to the part between the strokes.
            let (top, bottom) = (at.max(width), (at + len).min(outer.height - width));
            if bottom <= top {
                continue;
            }
            for x in [outer.x, outer.x + outer.width - width] {
                out.push(Rectangle::new(
                    Point::new(x, outer.y + top),
                    Size::new(width, bottom - top),
                ));
            }
        }
    }
    out
}

/// The ring's outer edge around a control at `bounds`.
pub fn ring_bounds(bounds: Rectangle) -> Rectangle {
    bounds.expand(RING_OFFSET + RING_WIDTH)
}

/// Whether a [`FocusRing`] shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Focus {
    /// The caller knows.
    Fixed(bool),
    /// Whether a focusable widget inside (a text input or editor) has the keyboard focus.
    Inner,
}

/// The focus ring around a control (see the module docs). Build with [`focus_frame`] or
/// [`focus_ring`].
pub struct FocusRing<'a, M> {
    content: Element<'a, M>,
    focus: Focus,
}

#[derive(Default)]
struct RingState {
    inner_focused: bool,
}

/// Wraps a text input / editor: in Kreatura it gets the dashed ring while it has the keyboard
/// focus (its own focused border is the normal one there, [`style::text_input`]). Elsewhere it
/// draws nothing.
pub fn focus_frame<'a, M: 'a>(content: impl Into<Element<'a, M>>) -> Element<'a, M> {
    FocusRing {
        content: content.into(),
        focus: Focus::Inner,
    }
    .into()
}

/// Wraps a control the app tracks focus for: the dashed ring while `focused`, in Kreatura only.
pub fn focus_ring<'a, M: 'a>(content: impl Into<Element<'a, M>>, focused: bool) -> Element<'a, M> {
    FocusRing {
        content: content.into(),
        focus: Focus::Fixed(focused),
    }
    .into()
}

/// Asks the widgets below whether one of them has the keyboard focus.
struct AnyFocused(bool);

impl Operation for AnyFocused {
    fn traverse(&mut self, operate: &mut dyn FnMut(&mut dyn Operation)) {
        operate(self);
    }

    fn focusable(&mut self, _id: Option<&Id>, _bounds: Rectangle, state: &mut dyn Focusable) {
        self.0 |= state.is_focused();
    }
}

impl<M> Widget<M, iced::Theme, iced::Renderer> for FocusRing<'_, M> {
    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<RingState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(RingState::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        operation: &mut dyn Operation,
    ) {
        self.content
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, operation);
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, M>,
        viewport: &Rectangle,
    ) {
        self.content.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
        if self.focus == Focus::Inner {
            // Every frame starts with a redraw request, so the ring follows focus moved by a
            // click, by Tab or by a task.
            let mut q = AnyFocused(false);
            self.content
                .as_widget_mut()
                .operate(&mut tree.children[0], layout, renderer, &mut q);
            tree.state.downcast_mut::<RingState>().inner_focused = q.0;
        }
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        self.content.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        theme: &iced::Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        self.content.as_widget().draw(
            &tree.children[0],
            renderer,
            theme,
            style,
            layout,
            cursor,
            viewport,
        );
        let shown = match self.focus {
            Focus::Fixed(f) => f,
            Focus::Inner => tree.state.downcast_ref::<RingState>().inner_focused,
        };
        if shown && active() {
            use iced::advanced::Renderer as _;
            let c = color::accent();
            for d in dashes(ring_bounds(layout.bounds()), RING_WIDTH) {
                renderer.fill_quad(
                    Quad {
                        bounds: d,
                        border: Border::default(),
                        shadow: Shadow::default(),
                        snap: true,
                    },
                    c,
                );
            }
        }
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &iced::Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, M, iced::Theme, iced::Renderer>> {
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a, M: 'a> From<FocusRing<'a, M>> for Element<'a, M> {
    fn from(w: FocusRing<'a, M>) -> Self {
        Element::new(w)
    }
}

// --- cut paper -----------------------------------------------------------------------------------

/// The cut-paper polygon, as fractions of the box (CSS `polygon(0.8% 6%, 99% 0%, 100% 94%, 0%
/// 100%)`).
pub const CUT: [(f32, f32); 4] = [(0.008, 0.06), (0.99, 0.0), (1.0, 0.94), (0.0, 1.0)];

/// The outline of a cut-paper fill of `bounds`: [`CUT`], or, for a box with rounded corners of
/// `radius` (toggle tracks), the rounded box clipped to [`CUT`] (what CSS `clip-path` does to a
/// rounded element).
pub fn cut_outline(bounds: Rectangle, radius: f32) -> Vec<Point> {
    let quad: Vec<Point> = CUT
        .iter()
        .map(|&(fx, fy)| Point::new(bounds.x + fx * bounds.width, bounds.y + fy * bounds.height))
        .collect();
    let r = radius.min(bounds.width / 2.0).min(bounds.height / 2.0);
    if r <= 0.0 {
        return quad;
    }
    // The rounded box as a polygon (clockwise, 12 steps a corner) …
    let mut shape = Vec::new();
    let corners = [
        (bounds.x + bounds.width - r, bounds.y + r, -90.0_f32),
        (
            bounds.x + bounds.width - r,
            bounds.y + bounds.height - r,
            0.0,
        ),
        (bounds.x + r, bounds.y + bounds.height - r, 90.0),
        (bounds.x + r, bounds.y + r, 180.0),
    ];
    for (cx, cy, start) in corners {
        for i in 0..=12 {
            let a = (start + 90.0 * i as f32 / 12.0).to_radians();
            shape.push(Point::new(cx + r * a.cos(), cy + r * a.sin()));
        }
    }
    // … clipped to the quad (Sutherland–Hodgman; the quad is convex and clockwise).
    for i in 0..quad.len() {
        let (a, b) = (quad[i], quad[(i + 1) % quad.len()]);
        let inside = |p: Point| (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x) >= 0.0;
        let cross = |p: Point, q: Point| {
            let (d1, d2) = (
                (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x),
                (b.x - a.x) * (q.y - a.y) - (b.y - a.y) * (q.x - a.x),
            );
            let t = d1 / (d1 - d2);
            Point::new(p.x + t * (q.x - p.x), p.y + t * (q.y - p.y))
        };
        let input = std::mem::take(&mut shape);
        for j in 0..input.len() {
            let (p, q) = (input[j], input[(j + 1) % input.len()]);
            match (inside(p), inside(q)) {
                (true, true) => shape.push(q),
                (true, false) => shape.push(cross(p, q)),
                (false, true) => {
                    shape.push(cross(p, q));
                    shape.push(q);
                }
                (false, false) => {}
            }
        }
    }
    shape
}

/// What a [`CutPaper`] fills.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CutFill {
    /// A button of `kind` (its fill follows the pointer like the button's own would).
    Button {
        /// The button's kind; only [`ButtonKind::Primary`] is cut.
        kind: ButtonKind,
        /// Whether it can be pressed.
        enabled: bool,
        /// Drawn in its busy (pressed, not clickable) look.
        busy: bool,
    },
    /// A static fill of `color` with corners of `radius` (cut only when it is the accent).
    Solid {
        /// The fill.
        color: Color,
        /// The box's corner radius (kept when ≥ 10 px).
        radius: f32,
    },
}

impl CutFill {
    /// The colour to draw as cut paper in `status`, or `None` where nothing is cut (not
    /// Kreatura, or not a cream fill).
    fn color(self, status: Status) -> Option<Color> {
        if !active() {
            return None;
        }
        match self {
            Self::Button { kind, busy, .. } => style::cut_button_fill(kind, status, busy),
            Self::Solid { color: c, .. } => style::is_cut(c).then_some(c),
        }
    }

    fn radius(self) -> f32 {
        match self {
            Self::Button { .. } => 0.0,
            Self::Solid { radius, .. } => corner(radius),
        }
    }
}

/// Draws a cut-paper fill behind `content` (see the module docs). Build with [`cut_button`] /
/// [`cut_solid`].
pub struct CutPaper<'a, M> {
    content: Element<'a, M>,
    fill: CutFill,
}

#[derive(Default)]
struct CutState {
    pressed: bool,
}

/// Wraps a pvault-ui button of `kind` ([`crate::widget::button`] and friends): a primary button's
/// fill is drawn as cut paper in Kreatura in every state. Other kinds pass through.
pub fn cut_button<'a, M: 'a>(
    content: impl Into<Element<'a, M>>,
    kind: ButtonKind,
    enabled: bool,
    busy: bool,
) -> Element<'a, M> {
    CutPaper {
        content: content.into(),
        fill: CutFill::Button {
            kind,
            enabled,
            busy,
        },
    }
    .into()
}

/// Wraps a box whose style is [`style::cut_fill`]`(c, radius)`: drawn as cut paper in Kreatura
/// when `c` is the accent (kbd chips on the accent, accent bars, a toggle's "on" track).
pub fn cut_solid<'a, M: 'a>(
    content: impl Into<Element<'a, M>>,
    c: Color,
    radius: f32,
) -> Element<'a, M> {
    CutPaper {
        content: content.into(),
        fill: CutFill::Solid { color: c, radius },
    }
    .into()
}

impl<M> Widget<M, iced::Theme, iced::Renderer> for CutPaper<'_, M> {
    fn size(&self) -> Size<Length> {
        self.content.as_widget().size()
    }

    fn size_hint(&self) -> Size<Length> {
        self.content.as_widget().size_hint()
    }

    fn tag(&self) -> tree::Tag {
        tree::Tag::of::<CutState>()
    }

    fn state(&self) -> tree::State {
        tree::State::new(CutState::default())
    }

    fn children(&self) -> Vec<Tree> {
        vec![Tree::new(&self.content)]
    }

    fn diff(&self, tree: &mut Tree) {
        tree.diff_children(std::slice::from_ref(&self.content));
    }

    fn layout(
        &mut self,
        tree: &mut Tree,
        renderer: &iced::Renderer,
        limits: &layout::Limits,
    ) -> layout::Node {
        self.content
            .as_widget_mut()
            .layout(&mut tree.children[0], renderer, limits)
    }

    fn operate(
        &mut self,
        tree: &mut Tree,
        layout: Layout<'_>,
        renderer: &iced::Renderer,
        operation: &mut dyn Operation,
    ) {
        self.content
            .as_widget_mut()
            .operate(&mut tree.children[0], layout, renderer, operation);
    }

    fn update(
        &mut self,
        tree: &mut Tree,
        event: &Event,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        renderer: &iced::Renderer,
        clipboard: &mut dyn Clipboard,
        shell: &mut Shell<'_, M>,
        viewport: &Rectangle,
    ) {
        // The same press tracking as iced's button (which keeps its own private), seen before the
        // button captures the event.
        if let CutFill::Button { enabled: true, .. } = self.fill {
            let state = tree.state.downcast_mut::<CutState>();
            match event {
                Event::Mouse(mouse::Event::ButtonPressed(mouse::Button::Left))
                | Event::Touch(touch::Event::FingerPressed { .. }) => {
                    if cursor.is_over(layout.bounds()) {
                        state.pressed = true;
                    }
                }
                Event::Mouse(mouse::Event::ButtonReleased(mouse::Button::Left))
                | Event::Touch(touch::Event::FingerLifted { .. })
                | Event::Touch(touch::Event::FingerLost { .. }) => state.pressed = false,
                _ => {}
            }
        }
        self.content.as_widget_mut().update(
            &mut tree.children[0],
            event,
            layout,
            cursor,
            renderer,
            clipboard,
            shell,
            viewport,
        );
    }

    fn mouse_interaction(
        &self,
        tree: &Tree,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
        renderer: &iced::Renderer,
    ) -> mouse::Interaction {
        self.content.as_widget().mouse_interaction(
            &tree.children[0],
            layout,
            cursor,
            viewport,
            renderer,
        )
    }

    fn draw(
        &self,
        tree: &Tree,
        renderer: &mut iced::Renderer,
        theme: &iced::Theme,
        style: &renderer::Style,
        layout: Layout<'_>,
        cursor: mouse::Cursor,
        viewport: &Rectangle,
    ) {
        let bounds = layout.bounds();
        let status = match self.fill {
            CutFill::Button { enabled: false, .. } => Status::Disabled,
            // Pressed only while the cursor is still over it, as iced's button shows it.
            CutFill::Button { .. }
                if tree.state.downcast_ref::<CutState>().pressed && cursor.is_over(bounds) =>
            {
                Status::Pressed
            }
            CutFill::Button { .. } if cursor.is_over(bounds) => Status::Hovered,
            _ => Status::Active,
        };
        let Some(c) = self.fill.color(status) else {
            // Graphite and Signal: no cut fill, the content draws exactly as before.
            self.content.as_widget().draw(
                &tree.children[0],
                renderer,
                theme,
                style,
                layout,
                cursor,
                viewport,
            );
            return;
        };
        use iced::advanced::Renderer as _;
        if bounds.width > 0.0 && bounds.height > 0.0 {
            use iced::advanced::graphics::geometry::Renderer as _;
            let outline = cut_outline(Rectangle::with_size(bounds.size()), self.fill.radius());
            let path = Path::new(|p| {
                if let Some((first, rest)) = outline.split_first() {
                    p.move_to(*first);
                    for q in rest {
                        p.line_to(*q);
                    }
                    p.close();
                }
            });
            renderer.with_translation(Vector::new(bounds.x, bounds.y), |r| {
                let mut frame = Frame::new(r, bounds.size());
                frame.fill(&path, c);
                r.draw_geometry(frame.into_geometry());
            });
        }
        // The fill is a mesh, and iced draws a layer's quads before its meshes: the content (a
        // toggle's knob, a key chip's box) goes on a child layer, drawn after this one, so its quads
        // land above the fill (review 2026-11-25).
        renderer.with_layer(*viewport, |r| {
            self.content.as_widget().draw(
                &tree.children[0],
                r,
                theme,
                style,
                layout,
                cursor,
                viewport,
            );
        });
    }

    fn overlay<'b>(
        &'b mut self,
        tree: &'b mut Tree,
        layout: Layout<'b>,
        renderer: &iced::Renderer,
        viewport: &Rectangle,
        translation: Vector,
    ) -> Option<overlay::Element<'b, M, iced::Theme, iced::Renderer>> {
        self.content.as_widget_mut().overlay(
            &mut tree.children[0],
            layout,
            renderer,
            viewport,
            translation,
        )
    }
}

impl<'a, M: 'a> From<CutPaper<'a, M>> for Element<'a, M> {
    fn from(w: CutPaper<'a, M>) -> Self {
        Element::new(w)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tokens::color::with_theme;

    #[test]
    fn radius_seam() {
        for r in [0.0, 1.0, 3.0, 4.0, 6.0, 8.0, 10.0, 12.0, 32.0] {
            assert_eq!(corner_for(Theme::Graphite, r), r);
            assert_eq!(corner_for(Theme::Signal, r), r);
            let k = corner_for(Theme::Kreatura, r);
            assert_eq!(k, if r <= 8.0 { 0.0 } else { r }, "{r}");
        }
    }

    #[test]
    fn dashes_close_the_corners_and_stay_on_the_ring() {
        let outer = ring_bounds(Rectangle::new(
            Point::new(10.0, 10.0),
            Size::new(200.0, 34.0),
        ));
        assert_eq!(outer.x, 4.0);
        assert_eq!(outer.width, 212.0);
        let d = dashes(outer, RING_WIDTH);
        assert!(d.len() > 8);
        for q in &d {
            // Inside the ring's outer edge, and not inside its inner edge.
            assert!(q.x >= outer.x - 0.01 && q.x + q.width <= outer.x + outer.width + 0.01);
            assert!(q.y >= outer.y - 0.01 && q.y + q.height <= outer.y + outer.height + 0.01);
            let inner = outer.shrink(RING_WIDTH);
            let fully_inside = q.x >= inner.x + 0.01
                && q.x + q.width <= inner.x + inner.width - 0.01
                && q.y >= inner.y + 0.01
                && q.y + q.height <= inner.y + inner.height - 0.01;
            assert!(!fully_inside);
        }
        // The four corner squares are covered.
        for (x, y) in [
            (outer.x + 1.0, outer.y + 1.0),
            (outer.x + outer.width - 1.0, outer.y + 1.0),
            (outer.x + 1.0, outer.y + outer.height - 1.0),
            (outer.x + outer.width - 1.0, outer.y + outer.height - 1.0),
        ] {
            assert!(d.iter().any(|q| q.contains(Point::new(x, y))), "{x},{y}");
        }
        // There are gaps: it is dashed.
        let p = Point::new(outer.x + DASH + 1.0, outer.y + 1.0);
        assert!(!d.iter().any(|q| q.contains(p)));
    }

    #[test]
    fn cut_outline_is_the_polygon() {
        let b = Rectangle::new(Point::new(0.0, 0.0), Size::new(100.0, 50.0));
        let q = cut_outline(b, 0.0);
        assert_eq!(
            q,
            vec![
                Point::new(0.8, 3.0),
                Point::new(99.0, 0.0),
                Point::new(100.0, 47.0),
                Point::new(0.0, 50.0),
            ]
        );
        // A rounded track stays rounded and inside both shapes.
        let t = Rectangle::new(Point::new(0.0, 0.0), Size::new(36.0, 20.0));
        let o = cut_outline(t, 10.0);
        assert!(o.len() > 20);
        for p in &o {
            assert!(p.x >= -0.01 && p.x <= 36.01 && p.y >= -0.01 && p.y <= 20.01);
        }
    }

    #[test]
    fn cut_fills_only_in_kreatura() {
        let primary = CutFill::Button {
            kind: ButtonKind::Primary,
            enabled: true,
            busy: false,
        };
        let secondary = CutFill::Button {
            kind: ButtonKind::Secondary,
            enabled: true,
            busy: false,
        };
        for th in Theme::ALL {
            with_theme(th, || {
                let accent = color::accent();
                let solid = CutFill::Solid {
                    color: accent,
                    radius: 10.0,
                };
                let other = CutFill::Solid {
                    color: color::border(),
                    radius: 0.0,
                };
                for st in [
                    Status::Active,
                    Status::Hovered,
                    Status::Pressed,
                    Status::Disabled,
                ] {
                    let on = th == Theme::Kreatura;
                    assert_eq!(primary.color(st).is_some(), on, "{th} {st:?}");
                    assert_eq!(secondary.color(st), None);
                }
                assert_eq!(solid.color(Status::Active).is_some(), th == Theme::Kreatura);
                assert_eq!(other.color(Status::Active), None);
                assert_eq!(solid.radius(), 10.0);
            });
        }
    }
}
