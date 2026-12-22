import SwiftUI
import VaultKit

/// Unlocked. iPhone (compact width): the M-iPhone tab bar (Vault, Generator, Settings). iPad and
/// other regular widths: the M-iPad split view (sidebar with type filters + counts, list, detail).
struct MainView: View {
    @EnvironmentObject var session: VaultSession
    @Environment(\.horizontalSizeClass) private var sizeClass
    @StateObject private var items = ItemsModel()
    @State private var autofillPrompt = false

    var body: some View {
        Group {
            if sizeClass == .regular {
                SplitMainView(items: items)
            } else {
                TabView {
                    NavigationStack { VaultListView(items: items) }
                        .tabItem { Label { Text("Vault") } icon: { TabIcon(.menu) } }
                    NavigationStack { GeneratorView() }
                        .tabItem { Label { Text("Generator") } icon: { TabIcon(.generate) } }
                    NavigationStack { SettingsView() }
                        .tabItem { Label { Text("Settings") } icon: { TabIcon(.settings) } }
                }
            }
        }
        .environmentObject(items)
        .onAppear {
            if AppFlags.showAutoFillAfterSetup {
                AppFlags.showAutoFillAfterSetup = false
                autofillPrompt = true
            }
        }
        .fullScreenCover(isPresented: $autofillPrompt) { AutoFillSetupView { autofillPrompt = false } }
    }
}

/// A tab-bar icon from the design's set, rendered once as a template image (UIKit draws the bar).
struct TabIcon: View {
    let icon: PVShapes.Icon
    init(_ icon: PVShapes.Icon) { self.icon = icon }

    var body: some View {
        Image(uiImage: TabIcon.image(icon))
    }

    @MainActor private static var cache: [PVShapes.Icon: UIImage] = [:]

    @MainActor static func image(_ icon: PVShapes.Icon) -> UIImage {
        if let i = cache[icon] { return i }
        let r = ImageRenderer(content: PVIcon(icon, size: 24, color: .black))
        r.scale = 3
        let img = (r.uiImage ?? UIImage()).withRenderingMode(.alwaysTemplate)
        cache[icon] = img
        return img
    }
}

// MARK: model

/// What the list shows: everything, one item type, or the logins that need rotation (M-iPad sidebar).
enum ItemsFilter: Hashable {
    case all
    case kind(String)
    case rotation

    var title: String {
        switch self {
        case .all: return "All items"
        case let .kind(k): return ItemKinds.plural(k)
        case .rotation: return "Needs rotation"
        }
    }

    func matches(_ s: ItemSummary) -> Bool {
        switch self {
        case .all: return true
        // D122: a saved form is a form fill template too, on the same list.
        case let .kind(k): return s.kind == k || (k == "identity" && s.kind == "form_recipe")
        case .rotation: return s.needsRotation
        }
    }
}

/// The item summaries (no secrets, ffi README) shared by the list and the iPad sidebar counts.
@MainActor
final class ItemsModel: ObservableObject {
    /// Every summary of the current mode (trash or not), unfiltered: the sidebar counts.
    @Published private(set) var all: [ItemSummary] = []
    /// After the search (the core's) and the filter.
    @Published private(set) var shown: [ItemSummary] = []
    @Published private(set) var vaults: [VaultInfo] = []
    @Published var query = ""
    @Published var showTrash = false
    @Published var filter: ItemsFilter = .all
    /// The iPad's selected item.
    @Published var selected: String?
    let busy = Busy()

    func reload(_ session: VaultSession) {
        guard let c = session.client else { return }
        let q = query
        let trash = showTrash
        busy.run {
            self.vaults = try await c.vaults()
            let everything = try await c.items(filter: ItemFilter(vaultId: nil, query: nil, includeTrashed: trash))
                .filter { $0.trashed == trash }
            let found = q.isEmpty ? everything
                : try await c.items(filter: ItemFilter(vaultId: nil, query: q, includeTrashed: trash)).filter { $0.trashed == trash }
            self.all = everything
            self.shown = found.filter(self.filter.matches)
        }
    }

    func count(_ f: ItemsFilter) -> Int { all.filter(f.matches).count }

    /// Sets the summaries directly (render tests; no client).
    func setForTesting(_ items: [ItemSummary], vaults: [VaultInfo] = []) {
        all = items
        shown = items.filter(filter.matches)
        self.vaults = vaults
    }

    func clear() {
        all = []
        shown = []
        selected = nil
    }
}

// MARK: iPhone list

/// M-iPhone "Vault list" (+ "· recovery"): status, new item, title, the recovery banner, search,
/// rows with a letter tile, the rotation and sensitive marks.
struct VaultListView: View {
    @EnvironmentObject var session: VaultSession
    @ObservedObject var items: ItemsModel
    @ObservedObject private var busy: Busy
    @State private var creating = false
    @State private var showConnection = false

    init(items: ItemsModel) {
        self.items = items
        _busy = ObservedObject(wrappedValue: items.busy)
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Button { showConnection = Connection.shared.state == .tailscaleOff } label: { ConnectionLine() }
                        .buttonStyle(.plain)
                    Spacer()
                    ListMenu(items: items, reload: reload)
                    PVIconButton(.add, label: "New item", size: 22) { creating = true }.disabled(items.vaults.isEmpty)
                }
                Text(items.showTrash ? "Trash" : "Vault").pvTitle(32, relativeTo: .largeTitle)
                    .accessibilityAddTraits(.isHeader)
                if let r = session.status?.recovery { RecoveryBanner(info: r) }
                PVSearchField("Search \(items.all.count) items", text: $items.query)
                ItemRows(items: items.shown, chevrons: true) { s in
                    ItemDetailView(summary: s, onChange: reload)
                }
                if items.shown.isEmpty, !busy.running {
                    Text(items.query.isEmpty ? (items.showTrash ? "The trash is empty." : "No items yet.") : "Nothing matches.")
                        .foregroundStyle(PV.textMuted).padding(.top, 8)
                }
                ErrorLine(text: busy.error)
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 24)
        }
        .refreshable { await syncNow() }
        .pvScreen()
        .toolbar(.hidden, for: .navigationBar)
        .onChange(of: items.query) { _, _ in reload() }
        .onChange(of: session.lockGeneration) { _, _ in items.clear() }
        .sheet(isPresented: $creating) {
            NavigationStack { ItemEditorView(mode: .create(vaults: items.vaults), onSaved: reload) }
        }
        .sheet(isPresented: $showConnection) { TailscaleView(onClose: { showConnection = false }) }
        .task { reload() }
    }

    func reload() { items.reload(session) }

    func syncNow() async {
        do { try await session.sync() } catch {
            Connection.shared.report(error)
            busy.error = VaultSession.message(error)
        }
        reload()
    }
}

/// Lock now, sync, trash: the list's secondary actions in one menu.
struct ListMenu: View {
    @EnvironmentObject var session: VaultSession
    @ObservedObject var items: ItemsModel
    let reload: () -> Void

    var body: some View {
        Menu {
            Button { Task { await session.lock() } } label: { Label("Lock now", systemImage: "lock") }
            Button {
                Task {
                    do { try await session.sync() } catch {
                        Connection.shared.report(error)
                        items.busy.error = VaultSession.message(error)
                    }
                    reload()
                }
            } label: { Label("Sync now", systemImage: "arrow.triangle.2.circlepath") }
            Button {
                items.showTrash.toggle()
                items.selected = nil
                reload()
            } label: { Label(items.showTrash ? "Back to the vault" : "Trash", systemImage: items.showTrash ? "tray.full" : "trash") }
        } label: {
            PVIcon(.more, size: 22).frame(width: PV.touch, height: PV.touch).contentShape(Rectangle())
        }
        .foregroundStyle(PV.accentHover)
        .accessibilityLabel("More")
    }
}

/// The iPhone rows: links with chevrons.
struct ItemRows<Dest: View>: View {
    let items: [ItemSummary]
    let chevrons: Bool
    @ViewBuilder let destination: (ItemSummary) -> Dest

    var body: some View {
        LazyVStack(spacing: 0) {
            ForEach(items, id: \.itemId) { s in
                NavigationLink { destination(s) } label: { ItemRow(summary: s, chevron: chevrons) }
                    .buttonStyle(.plain)
                PVDivider()
            }
        }
    }
}

struct ItemRow: View {
    let summary: ItemSummary
    var chevron = true
    var selected = false

    var body: some View {
        HStack(spacing: 12) {
            ItemTile(summary: summary)
            VStack(alignment: .leading, spacing: 1) {
                Text(summary.title).font(PVType.sans(16, .medium)).lineLimit(1)
                    .foregroundStyle(selected ? PV.onSelection : PV.text)
                Text(summary.subtitle ?? ItemKinds.name(summary.kind)).pvMono(12, relativeTo: .caption1)
                    .foregroundStyle(selected ? PV.onSelectionMuted : PV.textMuted).lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if summary.favorite {
                Image(systemName: "star.fill").font(.system(size: 11)).foregroundStyle(selected ? PV.onSelectionMuted : PV.textMuted)
                    .accessibilityLabel("Favourite")
            }
            if summary.needsRotation {
                PVIcon(.rotate, size: 16, color: selected ? PV.onSelectionOr("attention", on: "selection_busy") : PV.attention).accessibilityHidden(false).accessibilityLabel("Needs rotation")
            }
            if summary.sensitive {
                PVIcon(.lock, size: 16, color: selected ? PV.onSelectionMuted : PV.textMuted).accessibilityHidden(false).accessibilityLabel("Sensitive")
            }
            if chevron { PVIcon(.chevronRight, size: 14, color: PV.borderStrong) }
        }
        .frame(minHeight: 58)
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }
}

enum ItemKinds {
    /// The types the sidebar filters by (M-iPad), in its order.
    static let sidebar = ["login", "secure_note", "card", "identity", "ssh_key", "keyring_secret"]

    static func icon(_ kind: String) -> PVShapes.Icon {
        switch kind {
        case "login": return .login
        case "secure_note": return .note
        case "card": return .card
        case "identity", "form_recipe": return .identity
        case "ssh_key": return .sshKey
        case "keyring_secret": return .keyring
        default: return .more
        }
    }

    static func name(_ kind: String) -> String {
        switch kind {
        case "login": return "Login"
        case "secure_note": return "Secure note"
        case "card": return "Card"
        case "identity", "form_recipe": return "Form fill"
        case "ssh_key": return "SSH key"
        case "keyring_secret": return "Keyring secret"
        default: return kind
        }
    }

    static func plural(_ kind: String) -> String {
        switch kind {
        case "login": return "Logins"
        case "secure_note": return "Secure notes"
        case "card": return "Cards"
        case "identity", "form_recipe": return "Form fill"
        case "ssh_key": return "SSH keys"
        case "keyring_secret": return "Keyring secrets"
        default: return kind
        }
    }
}

/// M-iPhone "Vault list · recovery": someone started a recovery of this account (api.md §4.12).
/// Cancelling needs a YubiKey step-up bound to the recovery.
struct RecoveryBanner: View {
    @EnvironmentObject var session: VaultSession
    let info: RecoveryBannerInfo
    @StateObject private var busy = Busy()

    var body: some View {
        PVBanner(.danger) {
            HStack(spacing: 8) {
                PVDangerGlyph(size: 14, cross: false)
                Text("Recovery in progress").font(PVType.sans(15, .bold)).foregroundStyle(PV.danger)
            }
            .accessibilityElement(children: .combine)
            .accessibilityAddTraits(.isHeader)
            TimelineView(.periodic(from: .now, by: 60)) { ctx in
                (Text("Started on \(info.deviceName ?? info.nodeName ?? "an unknown device"). It can finish in ")
                    + Text(DueFormat.countdown(to: Date(timeIntervalSince1970: Double(info.notBeforeMs) / 1000), now: ctx.date))
                    .font(Font(PVType.monoUIFont(14, category: .large) as CTFont))
                    + Text(". Not you? Cancel it now."))
                    .font(PVType.sans(14, relativeTo: .subheadline))
                    .fixedSize(horizontal: false, vertical: true)
            }
            Button("Cancel recovery · needs your key") {
                guard let c = session.client else { return }
                busy.run {
                    try await Ceremonies.stepUp(c, .recoverCancel, target: info.recoveryId)
                    try await c.cancelRecovery(recoveryId: info.recoveryId)
                    await session.refreshStatus()
                }
            }
            .pvButton(.dangerFill, fullWidth: false)
            .disabled(busy.running)
            ErrorLine(text: busy.error)
        }
    }
}

// MARK: iPad split view

/// M-iPad: sidebar (mark, type filters with counts, Generator, Settings, status), item list,
/// detail.
struct SplitMainView: View {
    @EnvironmentObject var session: VaultSession
    @ObservedObject var items: ItemsModel
    @State private var section: SplitSection = .items(.all)
    @State private var creating = false
    @State private var columns = NavigationSplitViewVisibility.all

    var body: some View {
        NavigationSplitView(columnVisibility: $columns) {
            sidebar
                .navigationSplitViewColumnWidth(min: 240, ideal: 280, max: 320)
        } content: {
            content
                .navigationSplitViewColumnWidth(min: 300, ideal: 360, max: 420)
        } detail: {
            detail
        }
        .navigationSplitViewStyle(.balanced)
        .sheet(isPresented: $creating) {
            NavigationStack { ItemEditorView(mode: .create(vaults: items.vaults), onSaved: reload) }
        }
        .onChange(of: section) { _, s in
            if case let .items(f) = s {
                items.filter = f
                items.selected = nil
                reload()
            }
        }
        .onChange(of: items.query) { _, _ in reload() }
        .onChange(of: session.lockGeneration) { _, _ in items.clear() }
        .task { reload() }
    }

    func reload() { items.reload(session) }

    var sidebar: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                PVMark(size: 22)
                Text("password vault").font(PVType.sans(18, .medium)).tracking(-0.6)
            }
            .frame(height: 44).padding(.horizontal, 8)
            .accessibilityElement(children: .combine)
            VStack(spacing: 2) {
                SidebarRow(section: $section, target: .items(.all), icon: .menu, title: "All items", count: items.count(.all))
                ForEach(ItemKinds.sidebar, id: \.self) { k in
                    if k != "keyring_secret" || items.count(.kind(k)) > 0 {
                        SidebarRow(section: $section, target: .items(.kind(k)), icon: ItemKinds.icon(k),
                                   title: ItemKinds.plural(k), count: items.count(.kind(k)))
                    }
                }
                SidebarRow(section: $section, target: .items(.rotation), icon: .rotate, title: "Needs rotation",
                           count: items.count(.rotation), warn: true)
            }
            Spacer()
            VStack(alignment: .leading, spacing: 2) {
                PVDivider().padding(.bottom, 8)
                SidebarRow(section: $section, target: .generator, icon: .generate, title: "Generator", count: nil)
                SidebarRow(section: $section, target: .settings, icon: .settings, title: "Settings", count: nil)
                ConnectionLine().padding(.horizontal, 12).padding(.top, 8)
            }
        }
        .padding(.horizontal, 12).padding(.top, 12).padding(.bottom, 20)
        .frame(maxHeight: .infinity, alignment: .top)
        .background(PV.surface.ignoresSafeArea())
        .toolbar(.hidden, for: .navigationBar)
    }

    @ViewBuilder var content: some View {
        switch section {
        case .generator:
            NavigationStack { GeneratorView() }
        case .settings:
            NavigationStack { SettingsView() }
        case .items:
            ItemsColumn(items: items, creating: $creating, reload: reload)
        }
    }

    @ViewBuilder var detail: some View {
        if case .items = section, let id = items.selected, let s = items.all.first(where: { $0.itemId == id }) {
            NavigationStack {
                ItemDetailView(summary: s, onChange: reload, wide: true).id(id)
            }
        } else {
            VStack(spacing: 12) {
                PVMark(size: 48, color: PV.borderStrong)
                if case .items = section { Text("Pick an item").foregroundStyle(PV.textMuted) }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .pvScreen()
        }
    }
}

enum SplitSection: Hashable {
    case items(ItemsFilter)
    case generator
    case settings
}

struct SidebarRow: View {
    @Binding var section: SplitSection
    let target: SplitSection
    let icon: PVShapes.Icon
    let title: String
    let count: Int?
    var warn = false

    var body: some View {
        let on = section == target
        // The sidebar is part of a busy screen (M-iPad): its selection is `selection_busy`.
        let iconColor = on ? PV.onSelectionOr(warn ? "attention" : "selection_icon", on: "selection_busy")
            : (warn ? PV.attention : PV.textMuted)
        Button { section = target } label: {
            HStack(spacing: 12) {
                PVIcon(icon, size: 20, color: iconColor)
                Text(title).foregroundStyle(on ? PV.onSelection : PV.text).frame(maxWidth: .infinity, alignment: .leading)
                if let count {
                    Text("\(count)").pvMono(13).foregroundStyle(iconColor)
                }
            }
            .padding(.horizontal, 12)
            .frame(minHeight: 44)
            .background(on ? PV.selectionBusy : Color.clear, in: RoundedRectangle(cornerRadius: PV.radiusMd))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(on ? .isSelected : [])
    }
}

/// The iPad's middle column: title, new item, search, rows.
struct ItemsColumn: View {
    @EnvironmentObject var session: VaultSession
    @ObservedObject var items: ItemsModel
    @ObservedObject private var busy: Busy
    @Binding var creating: Bool
    let reload: () -> Void

    init(items: ItemsModel, creating: Binding<Bool>, reload: @escaping () -> Void) {
        self.items = items
        _busy = ObservedObject(wrappedValue: items.busy)
        _creating = creating
        self.reload = reload
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(items.showTrash ? "Trash" : items.filter.title).pvTitle(28, relativeTo: .title)
                    .lineLimit(1).accessibilityAddTraits(.isHeader)
                Spacer()
                ListMenu(items: items, reload: reload)
                PVIconButton(.add, label: "New item", size: 22) { creating = true }.disabled(items.vaults.isEmpty)
            }
            .frame(minHeight: 44)
            .padding(.horizontal, 16)
            if let r = session.status?.recovery { RecoveryBanner(info: r).padding(.horizontal, 16) }
            PVSearchField("Search \(items.all.count) items", text: $items.query).padding(.horizontal, 16)
            ScrollView {
                LazyVStack(spacing: 2) {
                    ForEach(items.shown, id: \.itemId) { s in
                        ItemsColumnRow(summary: s, on: items.selected == s.itemId) { items.selected = s.itemId }
                    }
                    if items.shown.isEmpty, !busy.running {
                        Text(items.query.isEmpty ? "Nothing here." : "Nothing matches.").foregroundStyle(PV.textMuted).padding(.top, 8)
                    }
                    ErrorLine(text: busy.error)
                }
                .padding(.horizontal, 8)
            }
            .refreshable {
                do { try await session.sync() } catch {
                    Connection.shared.report(error)
                    busy.error = VaultSession.message(error)
                }
                reload()
            }
        }
        .padding(.top, 12)
        .pvScreen()
        .toolbar(.hidden, for: .navigationBar)
    }
}

struct ItemsColumnRow: View {
    let summary: ItemSummary
    let on: Bool
    let select: () -> Void

    var body: some View {
        Button(action: select) {
            ItemRow(summary: summary, chevron: false, selected: on)
                .padding(.horizontal, 10)
                .background(on ? PV.selectionBusy : Color.clear, in: RoundedRectangle(cornerRadius: PV.radiusMd))
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(on ? .isSelected : [])
    }
}
