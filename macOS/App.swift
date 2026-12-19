import SwiftUI
import UniformTypeIdentifiers

@main
struct Desktop: App {
    var body: some Scene {
        Window("ePodpisy", id: "editor") { Editor() }
            .defaultSize(width: 1080, height: 780)
    }
}

struct Editor: View {
    @AppStorage("profiles.v1") private var stored = Data()
    @State private var profiles = [Profile()]
    @State private var selected = 0
    @State private var identities = [Identity]()
    @State private var file: URL?
    @State private var pdf = Data()
    @State private var preview: NSImage?
    @State private var size = CGSize.zero
    @State private var page = 0
    @State private var count = 0
    @State private var zoom: CGFloat = 1
    @State private var point: CGPoint?
    @State private var online = false
    @State private var lock = false
    @State private var busy = false
    @State private var message = ""
    @State private var alert = false
    @State private var success = ""
    @State private var targeted = false
    private var profile: Profile { profiles[selected] }
    private var identity: Identity? { identities.first { $0.id == profile.fingerprint } }
    private var mark: Mark { Mark(profile: profile, name: identity?.name ?? "Jméno z certifikátu", date: Date()) }

    var body: some View {
        HStack(spacing: 0) {
            ZStack {
                Color(nsColor: .underPageBackgroundColor)
                if let preview { document(preview) }
                else {
                    VStack(spacing: 16) {
                        Image(systemName: "signature").font(.system(size: 60)).foregroundStyle(.teal)
                        Text("Přetáhněte sem PDF").font(.title2.bold())
                        Text("Dokument zůstává na tomto Macu.").foregroundStyle(.secondary)
                        Button("Vybrat dokument…", action: open).controlSize(.large).buttonStyle(.borderedProminent)
                    }
                }
                if targeted { RoundedRectangle(cornerRadius: 16).stroke(.teal, lineWidth: 3).padding() }
                if busy { ProgressView().padding(24).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16)) }
            }
            .dropDestination(for: URL.self) { urls, _ in
                guard !busy, let url = urls.first else { return false }
                load(url)
                return true
            } isTargeted: { targeted = $0 }
            Divider()
            VStack(spacing: 0) {
                settings
                Divider()
                VStack(alignment: .leading, spacing: 10) {
                    if !success.isEmpty { Label(success, systemImage: "checkmark.seal.fill").foregroundStyle(.green) }
                    Text(point == nil ? "Klikněte na místo podpisu v PDF." : "Polohu změníte kliknutím nebo tažením.")
                        .font(.callout).foregroundStyle(.secondary)
                    Button { sign(useArchive: false) } label: {
                        Label("Podepsat přes Touch ID", systemImage: "touchid").frame(maxWidth: .infinity)
                    }.buttonStyle(.borderedProminent).controlSize(.large)
                        .disabled(point == nil || identity == nil || identity?.expired == true || preview == nil)
                    if #available(macOS 15, *) {
                        Button("Podepsat z P12…") { sign(useArchive: true) }
                            .disabled(point == nil || identity == nil || identity?.expired == true || preview == nil)
                            .help("Jednorázově načíst původní P12 a potvrdit přes Touch ID.")
                    }
                }.padding(18)
            }.frame(width: 330)
        }.frame(minWidth: 880, minHeight: 640)
        .toolbar {
            Button(action: open) { Label("Otevřít PDF", systemImage: "folder") }.keyboardShortcut("o")
            if let file {
                Text(file.lastPathComponent).lineLimit(1).truncationMode(.middle).frame(maxWidth: 220)
                Button { render(page - 1) } label: { Image(systemName: "chevron.left") }.disabled(page == 0)
                Text("\(page + 1) / \(count)").monospacedDigit()
                Button { render(page + 1) } label: { Image(systemName: "chevron.right") }.disabled(page + 1 >= count)
                Button { zoom = max(1, zoom - 0.5) } label: { Image(systemName: "minus.magnifyingglass") }
                Button { zoom = min(4, zoom + 0.5) } label: { Image(systemName: "plus.magnifyingglass") }
                Button { clear() } label: { Label("Zavřít PDF", systemImage: "xmark.circle") }
            }
        }
        .disabled(busy)
        .onAppear {
            if let saved = try? JSONDecoder().decode([Profile].self, from: stored), !saved.isEmpty { profiles = saved }
            refresh()
        }
        .onChange(of: profiles) { _, value in
            if let data = try? JSONEncoder().encode(value) { stored = data }
        }
        .onOpenURL { if !busy { load($0) } }
        .alert("ePodpisy", isPresented: $alert) { Button("OK") {} } message: { Text(message) }
    }

    private var settings: some View {
        Form {
            Section("Podpisový profil") {
                Picker("Profil", selection: $selected) {
                    ForEach(profiles.indices, id: \.self) { i in Text(profiles[i].title).tag(i) }
                }
                HStack {
                    Button("Nový profil") {
                        profiles.append(Profile(title: "Profil \(profiles.count + 1)"))
                        selected = profiles.count - 1
                    }
                    Spacer()
                    Button("Smazat", role: .destructive) {
                        let old = selected
                        selected = 0
                        profiles.remove(at: old)
                    }.disabled(profiles.count == 1)
                }
                TextField("Název", text: $profiles[selected].title)
            }
            Section("Identita v Klíčence") {
                Picker("Certifikát", selection: $profiles[selected].fingerprint) {
                    Text("Vyberte…").tag("")
                    ForEach(identities) { item in
                        Text(item.label).tag(item.id).disabled(item.expired)
                    }
                    if identity == nil && !profile.fingerprint.isEmpty {
                        Text("Nedostupný certifikát").tag(profile.fingerprint)
                    }
                }
                if let identity {
                    Text(identity.label).font(.caption).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    if identity.issuer.contains("PostSignum") {
                        Toggle("Použít PostSignum Root QCA 4", isOn: Binding(
                            get: { profile.postSignum == true },
                            set: { profiles[selected].postSignum = $0 }
                        ))
                        Text("Ověřit jen tento profil přes kořen České pošty. Nastavení macOS se nezmění.")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                HStack {
                    Button("Importovat P12…", action: importIdentity)
                    Spacer()
                    Button("Obnovit", action: refresh)
                }
                Text("Po importu v Klíčence klikněte na Obnovit.").font(.caption).foregroundStyle(.secondary)
            }
            Section("Vzhled podpisu") {
                HStack { Spacer(); mark.scaleEffect(1.48).frame(width: 222, height: 74).shadow(radius: 1); Spacer() }
                TextField("Funkce nebo firma", text: $profiles[selected].caption)
                Picker("Písmo", selection: $profiles[selected].font) {
                    Text("Rukopis").tag("Snell Roundhand")
                    Text("Klasické").tag("Georgia")
                    Text("Moderní").tag("Helvetica Neue")
                }
                Picker("Barva", selection: $profiles[selected].ink) {
                    Text("Modrá").tag(0)
                    Text("Černá").tag(1)
                    Text("Zelená").tag(2)
                }
                Toggle("Místní datum a čas", isOn: $profiles[selected].date)
            }
            Section("Ověření") {
                Toggle("Kontrola odvolání online", isOn: $online)
                Text(online ? "macOS může kontaktovat vydavatele. Bez potvrzení stavu podpis neproběhne." :
                    "Důvěru kontroluje macOS. Odvolání se neověřuje. Bez časového razítka.")
                    .font(.caption).foregroundStyle(.secondary)
                Toggle("Požádat o uzamčení PDF", isOn: $lock)
            }
        }.formStyle(.grouped)
    }

    private func document(_ image: NSImage) -> some View {
        GeometryReader { geo in
            let scale = min((geo.size.width - 44) / size.width, (geo.size.height - 44) / size.height) * zoom
            ScrollView([.vertical, .horizontal]) {
                ZStack(alignment: .topLeading) {
                    Image(nsImage: image).resizable().frame(width: size.width * scale, height: size.height * scale)
                        .shadow(color: .black.opacity(0.14), radius: 5)
                    if let point {
                        mark.overlay(Rectangle().stroke(.teal, lineWidth: 1 / scale))
                            .scaleEffect(scale, anchor: .topLeading)
                            .offset(x: point.x * scale, y: point.y * scale)
                    }
                }.frame(width: size.width * scale, height: size.height * scale, alignment: .topLeading)
                .contentShape(Rectangle())
                .gesture(DragGesture(minimumDistance: 0).onChanged { event in
                    guard size.width >= 150 && size.height >= 50 else { return }
                    point = CGPoint(x: min(size.width - 150, max(0, event.location.x / scale - 75)),
                                    y: min(size.height - 50, max(0, event.location.y / scale - 25)))
                    success = ""
                })
                .padding(22).frame(minWidth: geo.size.width, minHeight: geo.size.height)
            }
        }
    }

    private func fail(_ error: Error) { message = error.localizedDescription; alert = true }
    private func refresh() {
        do { identities = try Identity.list() } catch { identities = []; fail(error) }
    }
    private func importIdentity() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = ["p12", "pfx"].compactMap { UTType(filenameExtension: $0) }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let app = URL(fileURLWithPath: "/System/Library/CoreServices/Applications/Keychain Access.app")
        NSWorkspace.shared.open([url], withApplicationAt: app, configuration: .init()) { _, error in
            if let error { DispatchQueue.main.async { fail(error) } }
        }
    }
    private func clear() {
        preview = nil; pdf = Data(); file = nil; point = nil; success = ""
        page = 0; count = 0; zoom = 1; lock = false
    }
    private func open() {
        guard !busy else { return }
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.pdf]
        if panel.runModal() == .OK, let url = panel.url { load(url) }
    }
    private func load(_ url: URL) {
        do {
            guard url.isFileURL, let n = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize,
                  n <= 52428800 else { throw Failure("Vyberte místní PDF do 50 MB.") }
            let bytes = try Data(contentsOf: url)
            clear()
            file = url
            pdf = bytes
            render(0)
        } catch { fail(error) }
    }
    private func render(_ index: Int) {
        guard !busy else { return }
        let request = Request(pdf: pdf, page: index)
        busy = true
        Task { @MainActor in
            defer { busy = false }
            do {
                let response = try await Task.detached { try Engine.run(request) }.value
                guard let bytes = response.image, let image = NSImage(data: bytes), let w = response.width,
                      let h = response.height, let pages = response.count, w > 0, h > 0 else {
                    throw Failure("Náhled nelze načíst.")
                }
                size = CGSize(width: w, height: h)
                preview = image; count = pages; page = index; point = nil
            } catch {
                if preview == nil { clear() }
                fail(error)
            }
        }
    }
    @available(macOS 15, *)
    private func chooseArchive(for identity: Identity) throws -> Identity? {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = ["p12", "pfx"].compactMap { UTType(filenameExtension: $0) }
        panel.message = "Vyberte původní P12 pro \(identity.name) · \(identity.id.prefix(10))."
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        guard var data = try handle.read(upToCount: 1048577), data.count <= 1048576 else {
            throw Failure("Vyberte soubor P12 do 1 MB.")
        }
        defer { data.resetBytes(in: data.startIndex..<data.endIndex) }
        let dialog = NSAlert()
        dialog.messageText = "Heslo k P12"
        dialog.informativeText = "Soubor \(url.lastPathComponent) se použije pouze pro tento podpis. Heslo se neuloží. Následuje potvrzení Touch ID."
        let field = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 300, height: 26))
        dialog.accessoryView = field
        dialog.addButton(withTitle: "Pokračovat")
        dialog.addButton(withTitle: "Zrušit")
        dialog.window.initialFirstResponder = field
        defer { field.stringValue = "" }
        guard dialog.runModal() == .alertFirstButtonReturn else { return nil }
        return try identity.fromArchive(data, password: field.stringValue)
    }

    private func sign(useArchive: Bool) {
        guard !busy, let identity, let point, let file else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.pdf]
        panel.nameFieldStringValue = file.deletingPathExtension().lastPathComponent + "-podepsano.pdf"
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        guard destination.resolvingSymlinksInPath() != file.resolvingSymlinksInPath() else {
            fail(Failure("Vyberte nový název pro podepsanou kopii.")); return
        }
        busy = true
        success = ""
        let verifyOnline = online
        let usePostSignum = profile.postSignum == true && identity.issuer.contains("PostSignum")
        Task { @MainActor in
            defer { busy = false }
            do {
                let chain = try await Task.detached { try identity.chain(online: verifyOnline, postSignum: usePostSignum) }.value
                let signer: Identity
                if useArchive {
                    guard #available(macOS 15, *), let temporary = try chooseArchive(for: identity) else { return }
                    signer = temporary
                } else {
                    signer = identity
                }
                try await identity.authorize(file: file.lastPathComponent, page: page)
                let request = try Request(pdf: pdf, page: page, x: point.x, y: point.y,
                                          mark: mark.png(), chain: chain, lock: lock)
                let result = try await Task.detached { try Engine.run(request, sign: signer.sign) }.value
                guard let bytes = result.result else { throw Failure("Podpis se nezdařil.") }
                try bytes.write(to: destination, options: .atomic)
                success = "Podpis ověřen a uložen jako \(destination.lastPathComponent)"
                NSWorkspace.shared.activateFileViewerSelecting([destination])
            } catch { fail(error) }
        }
    }
}
