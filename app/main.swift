import SwiftUI
import Combine
import AppKit
import ServiceManagement
import WebKit
import CommonCrypto
import Security

let home = FileManager.default.homeDirectoryForCurrentUser
let dataDir: URL = {
    // SITES_NO_VPN_DATA — другая папка данных (для разработки и скриншотов).
    let env = ProcessInfo.processInfo.environment["SITES_NO_VPN_DATA"]
    let d = env.map { URL(fileURLWithPath: $0) } ?? home.appendingPathComponent("Library/Application Support/SitesNoVPN")
    try? FileManager.default.createDirectory(at: d, withIntermediateDirectories: true)
    return d
}()
let sitesURL = dataDir.appendingPathComponent("sites.txt")
let cidrsURL = dataDir.appendingPathComponent("bypass-cidrs.txt")
/// Сайт, открытый разово: живёт, пока открыто его окно. Файл есть только в это время.
let tempURL = dataDir.appendingPathComponent("temp-sites.txt")
var resolverArgs: [String] { [scriptURL.path, "--sites", sitesURL.path, "--also", tempURL.path, "--cidrs-out", cidrsURL.path, "--cache", cacheURL.path] }
let cacheURL = home.appendingPathComponent("Library/Caches/sites-no-vpn-as.json")
let scriptURL = Bundle.main.url(forResource: "resolve-sites", withExtension: "py")!
let daemonLabel = "local.sites-no-vpn.bypass"
/// Убирает службы vpn-bypass под другими именами (из ранних версий), кроме текущей.
let legacyCleanup = "for f in /Library/LaunchDaemons/*.vpn-bypass.plist; do [ -e \"$f\" ] && [ \"$f\" != \(installedPlist) ] "
    + "&& { launchctl bootout system \"$f\" 2>/dev/null; rm -f \"$f\"; }; done; "
let installedDaemon = "/usr/local/libexec/vpn-bypass"
let installedPlist = "/Library/LaunchDaemons/\(daemonLabel).plist"

/// python3, dig и whois есть в macOS, но python3 работает только с Command Line Tools.
func hasPython() -> Bool { sh("/usr/bin/xcode-select", ["-p"]).0 == 0 }

/// Как часто служба сама перепроверяет маршруты, в секундах. Настраивается в окне.
let intervalChoices: [(Int, String)] = [(15, "15 секунд"), (60, "1 минута"), (300, "5 минут"), (900, "15 минут"), (3600, "1 час")]
let intervalRange = 10...86400 // свой интервал: от 10 секунд до суток
let intervalUnits: [(Int, (String, String, String))] = [(1, ("секунду", "секунды", "секунд")), (60, ("минуту", "минуты", "минут")), (3600, ("час", "часа", "часов"))]
/// «4 часа», «90 секунд»: интервал словами, в форме для «раз в …».
func intervalText(_ v: Int) -> String {
    let u = intervalUnit(v), f = intervalUnits.first { $0.0 == u }!.1
    return plural(v / u, f.0, f.1, f.2)
}
/// Интервал, с которым служба работает сейчас (из установленного plist); 0, если службы нет.
func daemonInterval() -> Int {
    guard let d = FileManager.default.contents(atPath: installedPlist),
          let p = try? PropertyListSerialization.propertyList(from: d, format: nil) as? [String: Any] else { return 0 }
    return p["StartInterval"] as? Int ?? 0
}
func intervalUnit(_ v: Int) -> Int { v % 3600 == 0 ? 3600 : v % 60 == 0 ? 60 : 1 }
func checkInterval() -> Int {
    let v = UserDefaults.standard.integer(forKey: "checkInterval")
    return intervalRange.contains(v) ? v : 300
}

/// Описание службы launchd: следит за списком подсетей этого пользователя.
func daemonPlist() -> String {
    let list = cidrsURL.path.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
    return """
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0">
    <dict>
      <key>Label</key><string>\(daemonLabel)</string>
      <key>ProgramArguments</key>
      <array><string>\(installedDaemon)</string><string>\(list)</string></array>
      <key>RunAtLoad</key><true/>
      <key>StartInterval</key><integer>\(checkInterval())</integer>
      <key>WatchPaths</key>
      <array>
        <string>\(list)</string>
        <string>/Library/Preferences/SystemConfiguration/com.apple.network.identification.plist</string>
      </array>
      <key>StandardErrorPath</key><string>/var/log/vpn-bypass.log</string>
    </dict>
    </plist>

    """
}

func sh(_ path: String, _ args: [String]) -> (Int32, String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: path)
    p.arguments = args
    p.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": home.path]
    let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
    do { try p.run() } catch { return (-1, "\(error)") }
    let data = pipe.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (p.terminationStatus, String(decoding: data, as: UTF8.self))
}

/// Русское склонение: plural(5, "сайт", "сайта", "сайтов") -> "5 сайтов".
func plural(_ n: Int, _ one: String, _ few: String, _ many: String) -> String {
    let m10 = n % 10, m100 = n % 100
    let w = m10 == 1 && m100 != 11 ? one : (2...4).contains(m10) && !(12...14).contains(m100) ? few : many
    return "\(n) \(w)"
}

struct NetStatus: Identifiable, Equatable { let id: String; let ok: Bool }

/// Сайт и привязанные к нему дополнительные адреса (плеер, видео, статика).
struct Site: Identifiable, Equatable { var name: String; var extras: [String] = []; var id: String { name } }
let parentMark = "# ← "

final class Model: ObservableObject {
    @Published var sites: [Site] = []
    @Published var newSite = ""
    @Published var log = ""
    @Published var busy = false
    @Published var nets: [NetStatus] = []
    @Published var installed = false
    @Published var error = ""
    @Published var python = true  // уточняется в refresh()
    @Published var interval = checkInterval() {
        didSet { UserDefaults.standard.set(interval, forKey: "checkInterval"); refresh() }
    }
    @Published var customInterval = !intervalChoices.contains { $0.0 == checkInterval() }
    @Published var customText = String(checkInterval() / intervalUnit(checkInterval()))
    @Published var customUnit = intervalUnit(checkInterval())
    /// Свой интервал из поля: число и единица, в допустимых пределах.
    func setCustomInterval() {
        let n = Int(customText.trimmingCharacters(in: .whitespaces)) ?? 0
        let v = min(max(n * customUnit, intervalRange.lowerBound), intervalRange.upperBound)
        customUnit = intervalUnit(v); customText = String(v / customUnit)
        if v != interval { interval = v }
    }
    @Published var daemonEvery = 0
    /// Служба стоит, но с другими настройками (например, сменили интервал): нужно применить.
    var needsApply: Bool { !installed && FileManager.default.fileExists(atPath: installedPlist) }
    @Published var hideIcon = UserDefaults.standard.bool(forKey: "hideIcon") {
        didSet { UserDefaults.standard.set(hideIcon, forKey: "hideIcon") }
    }

    static let shared = Model()
    init() { load(); DispatchQueue.main.async { self.refresh() } }

    func load() {
        let text = (try? String(contentsOf: sitesURL, encoding: .utf8)) ?? ""
        var res: [Site] = []
        for raw in text.split(separator: "\n").map(String.init) {
            let parts = raw.components(separatedBy: parentMark)
            let value = (parts[0].split(separator: "#", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
                .trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty else { continue }
            if parts.count > 1, let i = res.firstIndex(where: { $0.name == parts[1].trimmingCharacters(in: .whitespaces) }) {
                res[i].extras.append(value)
            } else {
                res.append(Site(name: value))
            }
        }
        sites = res
    }

    func save() {
        var out = "# Сайты, которые должны открываться БЕЗ VPN. Редактируется из приложения «Сайты без VPN».\n"
        out += "# Строки с «← сайт» — адреса, найденные проверкой этого сайта (плеер, видео и т. п.).\n"
        for s in sites {
            out += s.name + "\n"
            for e in s.extras { out += "\(e)  \(parentMark)\(s.name)\n" }
        }
        try? out.write(to: sitesURL, atomically: true, encoding: .utf8)
    }

    /// Разбирает поле ввода: (домен, адрес для открытия). Поле при этом очищается.
    private func takeInput() -> (String, String)? {
        var s = newSite.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let u = URL(string: s), let host = u.host { s = host }
        if s.hasPrefix("www.") { s.removeFirst(4) }
        s = s.split(separator: "/").first.map(String.init) ?? s
        let url = newSite.contains("://") ? newSite.trimmingCharacters(in: .whitespacesAndNewlines) : "https://\(s)"
        newSite = ""
        return s.isEmpty ? nil : (s, url)
    }

    /// Окно открываем, когда сайт уже идёт мимо VPN: иначе страница загрузится через VPN.
    private func openWhenDirect(_ s: String, _ url: String, temp: Bool) {
        DispatchQueue.global().async {
            for _ in 0..<15 {
                let out = sh("/sbin/route", ["-n", "get", s]).1
                if out.contains("interface: en") { break }
                Thread.sleep(forTimeInterval: 1)
            }
            DispatchQueue.main.async {
                if temp && self.tempSite?.name != s { return }
                Probe.open(site: s, url: url, temp: temp)
            }
        }
    }

    func add() {
        guard let (s, url) = takeInput() else { return }
        guard !sites.contains(where: { $0.name == s }) else { Probe.open(site: s, url: url); return }
        if tempSite?.name == s { keepTemp(); return }
        sites.append(Site(name: s)); save()
        apply { self.openWhenDirect(s, url, temp: false) }
    }

    // MARK: Разовое открытие: сайт идёт мимо VPN, пока открыто его окно, и в список не попадает.

    @Published var tempSite: Site?

    private func saveTemp() {
        guard let t = tempSite else { try? FileManager.default.removeItem(at: tempURL); return }
        let out = ([t.name] + t.extras.map { "\($0)  \(parentMark)\(t.name)" }).joined(separator: "\n") + "\n"
        try? out.write(to: tempURL, atomically: true, encoding: .utf8)
    }

    func openOnce() {
        guard let (s, url) = takeInput() else { return }
        guard !sites.contains(where: { $0.name == s }) else { Probe.open(site: s, url: url); return }
        guard installed else { error = "Сначала включите службу кнопкой «Включить»."; return }
        if let c = Probe.current, c.temp { c.temp = false }  // прежний разовый сайт заменяем без лишнего пересчёта
        Probe.current?.window?.close()
        tempSite = Site(name: s); saveTemp()
        apply(install: false) { self.openWhenDirect(s, url, temp: true) }
    }

    func addTempExtras(_ entries: [String], then done: @escaping () -> Void) {
        guard var t = tempSite else { return }
        for e in entries where !t.extras.contains(e) && e != t.name { t.extras.append(e) }
        tempSite = t; saveTemp(); apply(install: false, then: done)
    }

    /// Окно разового сайта закрыли: возвращаем его под VPN.
    func endTemp() {
        guard tempSite != nil else { return }
        tempSite = nil; saveTemp(); apply(install: false)
    }

    /// Разовый сайт оставляем в списке насовсем. Маршруты уже стоят, пересчёт не нужен.
    func keepTemp() {
        guard let t = tempSite else { return }
        tempSite = nil
        if !sites.contains(where: { $0.name == t.name }) { sites.append(t) }
        save(); saveTemp()
    }

    /// После вылета или выхода с открытым разовым окном: убираем хвост при запуске.
    func cleanupTemp() {
        guard tempSite == nil, FileManager.default.fileExists(atPath: tempURL.path) else { return }
        saveTemp(); apply(install: false)
    }

    func addExtras(_ site: String, _ entries: [String]) {
        guard let i = sites.firstIndex(where: { $0.name == site }) else { return }
        for e in entries where !sites[i].extras.contains(e) && e != site { sites[i].extras.append(e) }
        save(); apply()
    }

    func remove(_ s: String) { sites.removeAll { $0.name == s }; save(); apply() }

    /// Есть ли маршрут подсети через физический интерфейс (en*), а не через VPN (utun*).
    private var refreshing = false
    private var lastRefresh = Date.distantPast
    private var lastNudge = Date.distantPast

    /// Статус нужен только глазам: обновляем его, лишь когда окно открыто, раз в 30 секунд
    /// (чаще — пока маршруты ещё применяются). Маршруты держит служба, от этого они не зависят.
    func tick() {
        guard !busy else { return }
        let open = NSApp.windows.contains { $0.isVisible && !$0.className.contains("StatusBar") }
        guard open else { return }
        let every: TimeInterval = health == .waiting ? 3 : 30
        if Date().timeIntervalSince(lastRefresh) >= every { refresh() }
    }

    private var pythonChecked = false

    /// Маршруты подсетей через физический интерфейс (en*): "146.255.208.0/20" и т. п.
    /// Один вызов netstat вместо отдельного процесса на каждую подсеть.
    static func directNets() -> Set<String> {
        var res = Set<String>()
        for line in sh("/usr/sbin/netstat", ["-rn", "-f", "inet"]).1.split(separator: "\n") {
            let p = line.split(separator: " ", omittingEmptySubsequences: true)
            guard p.count >= 4, p[3].hasPrefix("en"), p[0].first?.isNumber == true else { continue }
            let dm = p[0].split(separator: "/")
            var oct = dm[0].split(separator: ".").map(String.init)
            let given = oct.count
            while oct.count < 4 { oct.append("0") }
            let mask = dm.count > 1 ? String(dm[1]) : String(given * 8)  // без маски netstat пишет классовую сеть
            res.insert(oct.joined(separator: ".") + "/" + mask)
        }
        return res
    }

    /// Состояние службы и маршрутов. Считается в фоне: главный поток (окно) не ждёт.
    func refresh() {
        guard !refreshing else { return }
        refreshing = true
        lastRefresh = Date()
        let checkPython = !pythonChecked || !python
        DispatchQueue.global(qos: .utility).async {
            let py = checkPython ? hasPython() : true
            let inst = self.daemonIsCurrent()
            let every = daemonInterval()
            let text = (try? String(contentsOf: cidrsURL, encoding: .utf8)) ?? ""
            let direct = Model.directNets()
            let nets = text.split(separator: "\n").map(String.init).filter { !$0.isEmpty }
                .map { NetStatus(id: $0, ok: direct.contains($0)) }
            DispatchQueue.main.async {
                self.refreshing = false
                self.pythonChecked = true
                if self.python != py { self.python = py }
                if self.installed != inst { self.installed = inst }
                if self.daemonEvery != every { self.daemonEvery = every }
                if self.nets != nets { self.nets = nets }
                // Служба сама проверяет маршруты раз в 5 минут и при смене сети. Если окно видит, что маршруты
                // слетели (VPN переподключился), будим её сразу: она следит за изменением файла списка.
                if inst, nets.contains(where: { !$0.ok }), Date().timeIntervalSince(self.lastNudge) > 10 {
                    self.lastNudge = Date()
                    try? FileManager.default.setAttributes([.modificationDate: Date()], ofItemAtPath: cidrsURL.path)
                }
            }
        }
    }

    var bundledDaemon: URL { Bundle.main.url(forResource: "vpn-bypass", withExtension: nil)! }

    func daemonIsCurrent() -> Bool {
        FileManager.default.contentsEqual(atPath: installedDaemon, andPath: bundledDaemon.path)
            && (try? String(contentsOfFile: installedPlist, encoding: .utf8)) == daemonPlist()
    }

    func q(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    /// Ставит службу от root. macOS сама спросит пароль администратора.
    func installDaemon() -> Bool {
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("\(daemonLabel).plist")
        guard (try? daemonPlist().write(to: tmp, atomically: true, encoding: .utf8)) != nil else { return false }
        let cmd = legacyCleanup + [
            "mkdir -p /usr/local/libexec",
            "install -o root -g wheel -m 755 \(q(bundledDaemon.path)) \(installedDaemon)",
            "install -o root -g wheel -m 644 \(q(tmp.path)) \(installedPlist)",
            "(launchctl bootout system/\(daemonLabel) 2>/dev/null; true)",
            "launchctl bootstrap system \(installedPlist)",
        ].joined(separator: " && ")
        return runAdmin(cmd)
    }

    func uninstall() {
        let cmd = legacyCleanup + "launchctl bootout system/\(daemonLabel) 2>/dev/null; rm -f \(installedPlist); "
            + "for n in $(cat /var/db/vpn-bypass.state 2>/dev/null); do route -n delete -net $n; done; "
            + "rm -f \(installedDaemon) /var/db/vpn-bypass.state; true"
        _ = runAdmin(cmd)
        refresh()
    }

    func runAdmin(_ cmd: String) -> Bool {
        let esc = cmd.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(esc)\" with administrator privileges with prompt \"«Сайты без VPN» ставит службу, которая пускает выбранные сайты мимо VPN.\""
        let (code, out) = sh("/usr/bin/osascript", ["-e", script])
        if code != 0 { DispatchQueue.main.async { self.error = out.contains("-128") ? "Отменено." : out } }
        return code == 0
    }

    private let applyQueue = DispatchQueue(label: "apply")  // пересчёты по очереди: иначе старый может затереть новый
    func apply(install: Bool = true, then done: (() -> Void)? = nil) {
        busy = true; error = ""; log = "Ищу адреса сайтов…"
        applyQueue.async {
            let (code, out) = sh("/usr/bin/python3", resolverArgs)
            var ok = code == 0
            if ok && install && !self.daemonIsCurrent() {
                ok = self.installDaemon()
            }
            Thread.sleep(forTimeInterval: 3) // служба подхватывает изменения сама
            DispatchQueue.main.async {
                self.log = out
                self.busy = false
                if code != 0 { self.error = "Не удалось найти адреса, см. подробности." }
                else if out.contains("оставляю прежние") { self.error = "Часть адресов найти не удалось (возможно, нет сети). Оставил прежние." }
                self.refresh()
                done?()
            }
        }
    }
}

/// Флажок для вида (вместо @State: он стал макросом, а сборка идёт голым swiftc без плагинов).
final class Flag: ObservableObject { @Published var on = false }

enum Health { case needTools, notInstalled, busy, empty, ok, waiting }

extension Model {
    var health: Health {
        if !python { return .needTools }
        if busy { return .busy }
        if ProcessInfo.processInfo.environment["SITES_NO_VPN_DEMO"] != nil { return .ok }  // для скриншотов
        if !installed { return .notInstalled }
        if nets.isEmpty { return .empty }
        return nets.allSatisfy { $0.ok } ? .ok : .waiting
    }
}

let brand = LinearGradient(colors: [Color(red: 0.16, green: 0.78, blue: 0.69), Color(red: 0.33, green: 0.38, blue: 0.95)],
                           startPoint: .topLeading, endPoint: .bottomTrailing)

/// Значок сайта: favicon с самого сайта, пока грузится — буква на цветном круге.
struct SiteIcon: View {
    let name: String
    var color: Color {
        let h = name.unicodeScalars.reduce(0) { ($0 &* 31 &+ Int($1.value)) & 0xffff }
        return Color(hue: Double(h % 360) / 360, saturation: 0.55, brightness: 0.85)
    }
    var body: some View {
        AsyncImage(url: URL(string: "https://\(name)/favicon.ico")) { img in
            img.resizable().interpolation(.high).scaledToFit().padding(5)
                .background(Circle().fill(.white))
        } placeholder: {
            Text(String(name.prefix(1)).uppercased()).font(.system(size: 13, weight: .semibold, design: .rounded))
                .foregroundStyle(.white).frame(maxWidth: .infinity, maxHeight: .infinity).background(Circle().fill(color))
        }
        .frame(width: 30, height: 30).clipShape(Circle())
        .overlay(Circle().strokeBorder(.primary.opacity(0.08)))
    }
}

struct SiteRow: View {
    let site: Site
    @ObservedObject var m: Model
    @StateObject private var hv = Flag()
    @StateObject private var ask = Flag()
    var hover: Bool { hv.on }
    var body: some View {
        HStack(spacing: 10) {
            SiteIcon(name: site.name)
            VStack(alignment: .leading, spacing: 1) {
                Text(site.name).font(.system(.body, design: .rounded).weight(.medium))
                Text(ask.on ? (site.extras.isEmpty ? "Убрать сайт из списка?" : "Убрать сайт и \(plural(site.extras.count, "найденный адрес", "найденных адреса", "найденных адресов"))?")
                     : site.extras.isEmpty ? "только сам сайт" : "+ \(plural(site.extras.count, "адрес", "адреса", "адресов")): плеер, видео и т. п.")
                    .font(.caption).foregroundStyle(ask.on ? .primary : .secondary)
                    .help(site.extras.joined(separator: "\n"))
            }
            Spacer()
            Group {
                Button { Probe.open(site: site.name, url: "https://\(site.name)") } label: { Image(systemName: "sparkle.magnifyingglass") }
                    .help("Проверить сайт и найти, что ещё он грузит").accessibilityLabel("Проверить \(site.name)")
                Button { ask.on = true } label: { Image(systemName: "trash") }
                    .help("Убрать вместе с доп. адресами").accessibilityLabel("Убрать \(site.name)")
            }
            .buttonStyle(.borderless).foregroundStyle(.secondary).disabled(m.busy)
            .opacity(hover ? 1 : 0.35)
            .opacity(ask.on ? 0 : 1).frame(width: ask.on ? 0 : nil).clipped().accessibilityHidden(ask.on)
            if ask.on {
                Button("Отмена") { ask.on = false }.controlSize(.small).keyboardShortcut(.cancelAction)
                Button("Убрать", role: .destructive) { ask.on = false; m.remove(site.name) }
                    .buttonStyle(.borderedProminent).tint(.red).controlSize(.small).disabled(m.busy)
                    .accessibilityLabel("Убрать \(site.name) насовсем")
            }
        }
        .padding(.horizontal, 10).padding(.vertical, 7)
        .background(RoundedRectangle(cornerRadius: 10).fill(hover ? Color.primary.opacity(0.06) : .clear))
        .onHover { hv.on = $0 }
        .animation(.easeOut(duration: 0.12), value: hover)
    }
}

struct StatusCard: View {
    @ObservedObject var m: Model
    var look: (String, Color, String, String) {
        switch m.health {
        case .needTools: return ("wrench.and.screwdriver.fill", .orange, "Нужны Command Line Tools", "В них python3, без него приложение не найдёт адреса.")
        case .busy: return ("hourglass", .blue, "Применяю…", "Ищу адреса и обновляю маршруты.")
        case .notInstalled:
            return m.needsApply
                ? ("arrow.triangle.2.circlepath", .orange, "Нужно применить", "Настройки службы изменились. Пока она работает по-старому. macOS спросит пароль.")
                : ("bolt.slash.fill", .orange, "Выключено", "Нажмите «Включить», macOS спросит пароль один раз.")
        case .empty: return ("tray", .secondary, "Список пуст", "Весь трафик идёт через VPN.")
        case .ok: return ("checkmark.shield.fill", .green, "Работает", "\(plural(m.sites.count, "сайт открывается", "сайта открываются", "сайтов открываются")) мимо VPN.")
        case .waiting: return ("clock.fill", .orange, "Почти готово", "Часть подсетей ещё идёт через VPN, пара секунд.")
        }
    }
    var body: some View {
        let (icon, color, title, sub) = look
        HStack(spacing: 12) {
            ZStack {
                Circle().fill(color.opacity(0.18))
                if m.health == .busy { ProgressView().controlSize(.small) }
                else { Image(systemName: icon).font(.system(size: 16, weight: .semibold)).foregroundStyle(color) }
            }.frame(width: 38, height: 38)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.system(.headline, design: .rounded))
                Text(sub).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if !m.error.isEmpty { Text(m.error).font(.caption).foregroundStyle(.red).lineLimit(3) }
            }
            Spacer(minLength: 4)
            switch m.health {
            case .needTools:
                Button("Установить") { _ = sh("/usr/bin/xcode-select", ["--install"]) }.buttonStyle(.borderedProminent)
            case .notInstalled:
                Button(m.needsApply ? "Применить" : "Включить") { m.apply() }.buttonStyle(.borderedProminent).tint(.green)
            case .busy: EmptyView()
            default:
                Button { m.apply() } label: { Image(systemName: "arrow.clockwise") }
                    .buttonStyle(.borderless).help("Обновить адреса сайтов").accessibilityLabel("Обновить адреса")
            }
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 14).fill(color.opacity(0.08)))
        .overlay(RoundedRectangle(cornerRadius: 14).strokeBorder(color.opacity(0.18)))
        .animation(.easeInOut(duration: 0.2), value: m.health)
    }
}

/// Полоска «есть новая версия» под статусом. Пока обновления нет, её не видно.
struct UpdateBanner: View {
    @ObservedObject var u: Updater
    var body: some View {
        if !u.latest.isEmpty {
            HStack(spacing: 8) {
                Image(systemName: "arrow.down.circle.fill").foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 1) {
                    Text("Есть версия \(u.latest)").font(.callout.weight(.medium))
                    Text(u.state.isEmpty ? "У вас \(u.current). Приложение перезапустится само." : u.state)
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 4)
                if u.working { ProgressView().controlSize(.small) }
                else { Button("Обновить") { u.install() }.buttonStyle(.borderedProminent).controlSize(.small) }
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
            .background(RoundedRectangle(cornerRadius: 10).fill(Color.blue.opacity(0.08)))
        }
    }
}

/// Версия и настройки обновлений в панели «i».
struct UpdateSettings: View {
    @ObservedObject var u: Updater
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("Версия \(u.current)").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                Spacer()
                if u.working { ProgressView().controlSize(.mini) }
                Button("Проверить обновления") { u.check(quiet: false) }.buttonStyle(.link).font(.caption).disabled(u.working)
            }
            if u.latest.isEmpty && !u.state.isEmpty { Text(u.state).font(.caption).foregroundStyle(.secondary) }
            Toggle("Обновлять автоматически", isOn: $u.auto).toggleStyle(.switch).controlSize(.mini).font(.caption)
            Text("Раз в сутки приложение смотрит последний релиз на GitHub. Если автообновление выключено, оно только покажет кнопку «Обновить».")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
    }
}

struct ContentView: View {
    @ObservedObject var m = Model.shared
    @StateObject private var det = Flag()
    var details: Bool { det.on }
    let timer = Timer.publish(every: 3, on: .main, in: .common).autoconnect()

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                RoundedRectangle(cornerRadius: 9).fill(brand).frame(width: 34, height: 34)
                    .overlay(Image(systemName: "arrow.triangle.branch").font(.system(size: 16, weight: .bold)).foregroundStyle(.white))
                VStack(alignment: .leading, spacing: 0) {
                    Text("Сайты без VPN").font(.system(.title3, design: .rounded).weight(.bold))
                    Text("Эти сайты напрямую, остальное через VPN").font(.caption).foregroundStyle(.secondary)
                }
            }

            StatusCard(m: m)
            UpdateBanner(u: Updater.shared)

            HStack(spacing: 8) {
                Image(systemName: "plus.circle.fill").foregroundStyle(.secondary)
                TextField("Сайт или ссылка, например boosty.to", text: $m.newSite)
                    .textFieldStyle(.plain).onSubmit { m.add() }
                if !m.newSite.isEmpty {
                    Button("Разово") { m.openOnce() }.controlSize(.small).disabled(m.busy)
                        .help("Открыть сайт без VPN один раз, не добавляя в список. Закроете окно, и он снова пойдёт через VPN.")
                    Button("Добавить") { m.add() }.buttonStyle(.borderedProminent).controlSize(.small).disabled(m.busy)
                }
            }
            .padding(.horizontal, 10).padding(.vertical, 8)
            .background(RoundedRectangle(cornerRadius: 10).fill(Color.primary.opacity(0.05)))

            ScrollView {
                VStack(spacing: 2) {
                    if m.sites.isEmpty {
                        VStack(spacing: 6) {
                            Image(systemName: "globe").font(.largeTitle).foregroundStyle(.tertiary)
                            Text("Добавьте первый сайт").foregroundStyle(.secondary)
                        }.frame(maxWidth: .infinity).padding(.vertical, 30)
                    }
                    ForEach(m.sites) { SiteRow(site: $0, m: m) }
                }
            }
            .frame(height: m.sites.isEmpty ? 120 : min(CGFloat(m.sites.count) * 46 + 4, 320))

            if let t = m.tempSite {
                HStack(spacing: 8) {
                    Image(systemName: "clock.badge.checkmark").foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(t.name).font(.system(.body, design: .rounded).weight(.medium))
                        Text("Открыт разово. Закроете его окно, и он вернётся под VPN.").font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("В список") { if let p = Probe.current, p.temp { p.keep() } else { m.keepTemp() } }.controlSize(.small)
                }
                .padding(.horizontal, 10).padding(.vertical, 7)
                .background(RoundedRectangle(cornerRadius: 10).fill(Color.primary.opacity(0.05)))
            }

            if details {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("Настройки и подробности").font(.callout.weight(.semibold))
                        Spacer()
                        Button("Скрыть") { withAnimation { det.on = false } }.controlSize(.small)
                            .keyboardShortcut(.cancelAction)
                    }
                    HStack {
                        Text("Проверять маршруты раз в").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        Picker("", selection: Binding(
                            get: { m.customInterval ? 0 : m.interval },
                            set: { if $0 == 0 { m.customInterval = true } else { m.customInterval = false; m.interval = $0 } })) {
                            ForEach(intervalChoices, id: \.0) { Text($0.1).tag($0.0) }
                            Divider()
                            Text("Свой…").tag(0)
                        }.labelsHidden().controlSize(.small).fixedSize()
                    }
                    if m.customInterval {
                        HStack(spacing: 6) {
                            TextField("5", text: $m.customText).textFieldStyle(.roundedBorder).controlSize(.small)
                                .frame(width: 56).multilineTextAlignment(.trailing)
                                .onSubmit { m.setCustomInterval() }.accessibilityLabel("Свой интервал")
                            Picker("", selection: $m.customUnit) {
                                ForEach(intervalUnits, id: \.0) { u in
                                    Text(String(plural(Int(m.customText.trimmingCharacters(in: .whitespaces)) ?? 5, u.1.0, u.1.1, u.1.2).drop { $0 != " " }.dropFirst())).tag(u.0)
                                }
                            }.labelsHidden().controlSize(.small).fixedSize()
                            Button("Задать") { m.setCustomInterval() }.controlSize(.small)
                                .disabled((Int(m.customText.trimmingCharacters(in: .whitespaces)) ?? 0) * m.customUnit == m.interval)
                            Text("от 10 секунд до суток").font(.caption2).foregroundStyle(.secondary)
                        }
                    }
                    if m.daemonEvery > 0 && !m.busy {
                        if m.daemonEvery == m.interval {
                            Label("Служба проверяет раз в \(intervalText(m.interval)).", systemImage: "checkmark.circle.fill")
                                .font(.caption).foregroundStyle(.green)
                        } else {
                            HStack(spacing: 8) {
                                Label("Выбрано раз в \(intervalText(m.interval)), но служба пока проверяет раз в \(intervalText(m.daemonEvery)).", systemImage: "exclamationmark.triangle.fill")
                                    .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                                Button("Применить") { m.apply() }.controlSize(.small).buttonStyle(.borderedProminent)
                                    .help("macOS спросит пароль администратора")
                            }
                        }
                    }
                    Text("Если VPN переподключится, он заберёт сайты из списка себе, и до следующей проверки они будут открываться через VPN. Чем чаще проверка, тем быстрее они вернутся, но тем больше фоновой работы для мака. Когда вы меняете сеть, правите список или открываете это окно, проверка идёт сразу, без ожидания.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    Divider().padding(.vertical, 4)
                    UpdateSettings(u: Updater.shared)
                    Divider().padding(.vertical, 4)
                    Text("Подсети мимо VPN").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                    ScrollView {
                        VStack(alignment: .leading, spacing: 2) {
                            ForEach(m.nets) { n in
                                HStack(spacing: 6) {
                                    Image(systemName: n.ok ? "checkmark.circle.fill" : "clock.fill")
                                        .font(.system(size: 9)).foregroundStyle(n.ok ? Color.green : Color.orange)
                                        .accessibilityHidden(true)
                                    Text(n.id).font(.system(.caption, design: .monospaced))
                                    if !n.ok { Text("пока через VPN").font(.caption2).foregroundStyle(.orange) }
                                }
                                .accessibilityElement(children: .ignore)
                                .accessibilityLabel("\(n.id): \(n.ok ? "напрямую" : "пока через VPN")")
                            }
                            if !m.log.isEmpty {
                                Text(m.log).font(.system(.caption2, design: .monospaced)).foregroundStyle(.secondary)
                                    .textSelection(.enabled).padding(.top, 6)
                            }
                        }.frame(maxWidth: .infinity, alignment: .leading)
                    }.frame(height: 80)
                    HStack(spacing: 4) {
                        Image(systemName: BrowserCookies.safariReadable ? "checkmark.circle.fill" : "safari")
                            .foregroundStyle(BrowserCookies.safariReadable ? .green : .secondary)
                        Text(BrowserCookies.safariReadable ? "Куки Safari доступны" : "Куки Safari: нужен «Полный доступ к диску»")
                        if !BrowserCookies.safariReadable {
                            Button("Открыть настройки") {
                                NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")!)
                            }.buttonStyle(.link)
                        }
                    }.font(.caption)
                    if m.installed {
                        Button("Выключить и удалить службу") { m.uninstall() }.buttonStyle(.link).font(.caption)
                    }
                }
                .padding(10)
                .background(RoundedRectangle(cornerRadius: 10).fill(Color.primary.opacity(0.04)))
            }

            Divider()
            Toggle("Скрыть значок из строки меню", isOn: Binding(
                get: { m.hideIcon },
                set: { on in
                    m.hideIcon = on
                    // Вместе со значком исчезает и его окно: показываем обычное, чтобы приложение не «пропало».
                    if on { MainWindow.show() }
                })).toggleStyle(.switch).controlSize(.mini).font(.callout).foregroundStyle(.secondary)
            if m.hideIcon {
                Text("Чтобы снова открыть это окно, запустите «Сайты без VPN» из Finder или Spotlight.")
                    .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Toggle("Запускать при входе", isOn: Binding(
                    get: { SMAppService.mainApp.status == .enabled },
                    set: { on in
                        if on { try? SMAppService.mainApp.register() } else { try? SMAppService.mainApp.unregister() }
                        m.objectWillChange.send()
                    })).toggleStyle(.switch).controlSize(.mini)
                Spacer()
                Button { withAnimation { det.on.toggle() } } label: { Image(systemName: details ? "info.circle.fill" : "info.circle") }
                    .buttonStyle(.borderless).help("Подробности").accessibilityLabel("Подробности")
                Button { NSApp.terminate(nil) } label: { Image(systemName: "power") }
                    .buttonStyle(.borderless).help("Выйти").accessibilityLabel("Выйти")
            }
            .font(.callout).foregroundStyle(.secondary)
        }
        .padding(16)
        .frame(width: 380)
        .onAppear { m.load(); m.refresh() }
        .onReceive(timer) { _ in m.tick() }
    }
}

// MARK: - Куки из браузеров, чтобы в окне проверки не входить заново.
//
// Firefox и его форки: обычная SQLite-база, читается как есть.
// Chromium (Chrome, Яндекс, Arc, Brave, Edge, Opera, Vivaldi): значения зашифрованы AES-ключом
//   из Связки ключей; macOS один раз спросит разрешение на этот ключ.
// Safari: файл Cookies.binarycookies, доступен только при «Полном доступе к диску».
// Берём куки только проверяемого сайта и его поддоменов, из самого свежего браузера, где они есть.

enum BrowserCookies {
    enum Kind { case firefox, chromium(service: String, account: String), safari }
    struct Source { let browser: String; let kind: Kind; let path: URL; let date: Date }

    static let support = home.appendingPathComponent("Library/Application Support")
    static let firefoxFamily = [("Zen", "zen/Profiles"), ("Firefox", "Firefox/Profiles"), ("LibreWolf", "librewolf/Profiles"),
                                ("Floorp", "Floorp/Profiles"), ("Waterfox", "Waterfox/Profiles")]
    static let chromiumFamily = [("Chrome", "Google/Chrome", "Chrome Safe Storage", "Chrome"),
                                 ("Яндекс Браузер", "Yandex/YandexBrowser", "Yandex Safe Storage", "Yandex"),
                                 ("Arc", "Arc/User Data", "Arc Safe Storage", "Arc"),
                                 ("Brave", "BraveSoftware/Brave-Browser", "Brave Safe Storage", "Brave"),
                                 ("Edge", "Microsoft Edge", "Microsoft Edge Safe Storage", "Microsoft Edge"),
                                 ("Opera", "com.operasoftware.Opera", "Opera Safe Storage", "Opera"),
                                 ("Vivaldi", "Vivaldi", "Vivaldi Safe Storage", "Vivaldi"),
                                 ("Chromium", "Chromium", "Chromium Safe Storage", "Chromium")]
    static let safariFile = home.appendingPathComponent("Library/Containers/com.apple.Safari/Data/Library/Cookies/Cookies.binarycookies")

    /// Можно ли читать куки Safari (дан «Полный доступ к диску»).
    static var safariReadable: Bool { FileManager.default.isReadableFile(atPath: safariFile.path) }

    static func modDate(_ u: URL) -> Date {
        [u, URL(fileURLWithPath: u.path + "-wal")]
            .compactMap { try? $0.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate }.max() ?? .distantPast
    }

    static func sources() -> [Source] {
        let fm = FileManager.default
        var res: [Source] = []
        for (name, rel) in firefoxFamily {
            let dir = support.appendingPathComponent(rel)
            for prof in (try? fm.contentsOfDirectory(atPath: dir.path)) ?? [] {
                let db = dir.appendingPathComponent(prof).appendingPathComponent("cookies.sqlite")
                if fm.fileExists(atPath: db.path) { res.append(Source(browser: name, kind: .firefox, path: db, date: modDate(db))) }
            }
        }
        for (name, rel, service, account) in chromiumFamily {
            let dir = support.appendingPathComponent(rel)
            for prof in (try? fm.contentsOfDirectory(atPath: dir.path)) ?? [] where prof == "Default" || prof.hasPrefix("Profile") {
                for sub in ["Network/Cookies", "Cookies"] {
                    let db = dir.appendingPathComponent(prof).appendingPathComponent(sub)
                    if fm.fileExists(atPath: db.path) {
                        res.append(Source(browser: name, kind: .chromium(service: service, account: account), path: db, date: modDate(db)))
                        break
                    }
                }
            }
        }
        if safariReadable { res.append(Source(browser: "Safari", kind: .safari, path: safariFile, date: modDate(safariFile))) }
        return res.sorted { $0.date > $1.date }
    }

    /// Домен, по которому ищем куки: boosty.to для api.boosty.to, example.co.uk для www.example.co.uk.
    static func baseDomain(_ site: String) -> String {
        let parts = site.lowercased().filter { $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" }.split(separator: ".")
        let n = parts.count >= 3 && parts[parts.count - 2].count <= 3 && parts.last!.count == 2 ? 3 : 2
        return parts.suffix(n).joined(separator: ".")
    }

    static func matches(_ host: String, _ base: String) -> Bool {
        let h = host.hasPrefix(".") ? String(host.dropFirst()) : host
        return h == base || h.hasSuffix("." + base)
    }

    static func load(for site: String) -> (String, [HTTPCookie]) {
        let base = baseDomain(site)
        guard !base.isEmpty else { return ("", []) }
        for src in sources() {
            let c: [HTTPCookie]
            switch src.kind {
            case .firefox: c = firefox(src.path, base)
            case let .chromium(service, account): c = chromium(src.path, base, service: service, account: account)
            case .safari: c = safari(src.path, base)
            }
            if !c.isEmpty { return (src.browser, c) }
        }
        return ("", [])
    }

    /// Читает копию базы: браузер держит свою открытой. Копия удаляется сразу.
    static func query(_ db: URL, _ sql: String) -> [[String: Any]] {
        let fm = FileManager.default
        let tmp = fm.temporaryDirectory.appendingPathComponent("browser-cookies-\(UUID().uuidString)")
        try? fm.createDirectory(at: tmp, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tmp) }
        for suffix in ["", "-wal"] where fm.fileExists(atPath: db.path + suffix) {
            try? fm.copyItem(atPath: db.path + suffix, toPath: tmp.path + "/c" + suffix)
        }
        let (code, out) = sh("/usr/bin/sqlite3", ["-json", tmp.path + "/c", sql])
        guard code == 0, let data = out.data(using: .utf8) else { return [] }
        return (try? JSONSerialization.jsonObject(with: data) as? [[String: Any]]) ?? []
    }

    static func cookie(name: String, value: String, host: String, path: String, expires: Double?,
                       secure: Bool, httpOnly: Bool, sameSite: Int?) -> HTTPCookie? {
        if let e = expires, e < Date().timeIntervalSince1970 { return nil }
        var p: [HTTPCookiePropertyKey: Any] = [.name: name, .value: value, .domain: host, .path: path.isEmpty ? "/" : path]
        if let e = expires { p[.expires] = Date(timeIntervalSince1970: e) }
        if secure { p[.secure] = "TRUE" }
        if httpOnly { p[HTTPCookiePropertyKey("HttpOnly")] = "TRUE" }
        if sameSite == 1 { p[.sameSitePolicy] = HTTPCookieStringPolicy.sameSiteLax }
        if sameSite == 2 { p[.sameSitePolicy] = HTTPCookieStringPolicy.sameSiteStrict }
        return HTTPCookie(properties: p)
    }

    static func num(_ v: Any?) -> Double { (v as? NSNumber)?.doubleValue ?? 0 }

    // MARK: Firefox

    static func firefox(_ db: URL, _ base: String) -> [HTTPCookie] {
        let rows = query(db, "select name, value, host, path, expiry, isSecure, isHttpOnly, sameSite from moz_cookies "
                         + "where originAttributes = '' and (host = '\(base)' or host like '%.\(base)')")
        return rows.compactMap { r in
            guard let name = r["name"] as? String, let value = r["value"] as? String, let host = r["host"] as? String else { return nil }
            var exp = num(r["expiry"])
            if exp > 1e11 { exp /= 1000 }  // новые версии хранят миллисекунды
            return cookie(name: name, value: value, host: host, path: r["path"] as? String ?? "/", expires: exp,
                          secure: num(r["isSecure"]) == 1, httpOnly: num(r["isHttpOnly"]) == 1, sameSite: Int(num(r["sameSite"])))
        }
    }

    // MARK: Chromium

    static var keys: [String: Data] = [:]

    /// Пароль браузера из Связки ключей. Здесь macOS и показывает окно «Разрешить».
    static func chromiumKey(service: String, account: String) -> Data? {
        if let k = keys[service] { return k }
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
                                kSecAttrAccount as String: account, kSecReturnData as String: true,
                                kSecMatchLimit as String: kSecMatchLimitOne]
        var out: AnyObject?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let pass = out as? Data else { return nil }
        var key = Data(count: kCCKeySizeAES128)
        let salt = Array("saltysalt".utf8)
        let ok = key.withUnsafeMutableBytes { k in
            pass.withUnsafeBytes { p in
                CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), p.bindMemory(to: Int8.self).baseAddress, pass.count,
                                     salt, salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1), 1003,
                                     k.bindMemory(to: UInt8.self).baseAddress, kCCKeySizeAES128)
            }
        }
        guard ok == kCCSuccess else { return nil }
        keys[service] = key
        return key
    }

    static func aesDecrypt(_ data: Data, key: Data) -> Data? {
        let iv = [UInt8](repeating: 0x20, count: kCCBlockSizeAES128)
        var out = Data(count: data.count + kCCBlockSizeAES128)
        var moved = 0
        let outCount = out.count
        let st = out.withUnsafeMutableBytes { o in
            data.withUnsafeBytes { d in
                key.withUnsafeBytes { k in
                    CCCrypt(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                            k.baseAddress, key.count, iv, d.baseAddress, data.count, o.baseAddress, outCount, &moved)
                }
            }
        }
        guard st == kCCSuccess else { return nil }
        return out.prefix(moved)
    }

    static func hexData(_ s: String) -> Data {
        var d = Data(capacity: s.count / 2)
        var i = s.startIndex
        while i < s.endIndex, let j = s.index(i, offsetBy: 2, limitedBy: s.endIndex) {
            if let b = UInt8(s[i..<j], radix: 16) { d.append(b) }
            i = j
        }
        return d
    }

    static func chromium(_ db: URL, _ base: String, service: String, account: String) -> [HTTPCookie] {
        let rows = query(db, "select host_key, name, value, hex(encrypted_value) as ev, path, expires_utc, is_secure, is_httponly, samesite, "
                         + "(select value from meta where key = 'version') as ver from cookies "
                         + "where host_key = '\(base)' or host_key like '%.\(base)'")
        guard !rows.isEmpty, let key = chromiumKey(service: service, account: account) else { return [] }
        return rows.compactMap { r in
            guard let name = r["name"] as? String, let host = r["host_key"] as? String else { return nil }
            var value = r["value"] as? String ?? ""
            let enc = hexData(r["ev"] as? String ?? "")
            if value.isEmpty, enc.count > 3, enc.prefix(3) == Data("v10".utf8) {
                guard var plain = aesDecrypt(enc.dropFirst(3), key: key) else { return nil }
                // С версии базы 24 перед значением лежит SHA-256 домена (32 байта).
                let ver = Int(r["ver"] as? String ?? "") ?? Int(num(r["ver"]))
                if ver >= 24, plain.count >= 32 { plain = plain.dropFirst(32) }
                guard let v = String(data: plain, encoding: .utf8) else { return nil }
                value = v
            }
            guard !value.isEmpty else { return nil }
            let t = num(r["expires_utc"])  // микросекунды с 1601 года, 0 — до закрытия браузера
            let exp: Double? = t > 0 ? t / 1_000_000 - 11_644_473_600 : nil
            let ss = Int(num(r["samesite"]))
            return cookie(name: name, value: value, host: host, path: r["path"] as? String ?? "/", expires: exp,
                          secure: num(r["is_secure"]) == 1, httpOnly: num(r["is_httponly"]) == 1, sameSite: ss >= 1 ? ss : nil)
        }
    }

    // MARK: Safari

    static func safari(_ file: URL, _ base: String) -> [HTTPCookie] {
        guard let d = try? Data(contentsOf: file), d.count > 8, d.prefix(4) == Data("cook".utf8) else { return [] }
        let b = [UInt8](d)
        func be32(_ o: Int) -> Int { o + 4 <= b.count ? Int(b[o]) << 24 | Int(b[o+1]) << 16 | Int(b[o+2]) << 8 | Int(b[o+3]) : 0 }
        func le32(_ o: Int) -> Int { o + 4 <= b.count ? Int(b[o]) | Int(b[o+1]) << 8 | Int(b[o+2]) << 16 | Int(b[o+3]) << 24 : 0 }
        func le64d(_ o: Int) -> Double {
            guard o + 8 <= b.count else { return 0 }
            var v: UInt64 = 0
            for i in 0..<8 { v |= UInt64(b[o + i]) << (8 * UInt64(i)) }
            return Double(bitPattern: v)
        }
        func cstr(_ o: Int) -> String {
            guard o < b.count else { return "" }
            var e = o
            while e < b.count && b[e] != 0 { e += 1 }
            return String(decoding: b[o..<e], as: UTF8.self)
        }
        let pages = be32(4)
        var sizes: [Int] = []
        for i in 0..<pages { sizes.append(be32(8 + i * 4)) }
        var pageStart = 8 + pages * 4
        var res: [HTTPCookie] = []
        for size in sizes {
            let n = le32(pageStart + 4)
            for i in 0..<n {
                let c = pageStart + le32(pageStart + 8 + i * 4)
                let flags = le32(c + 8)
                let host = cstr(c + le32(c + 16))
                guard matches(host, base) else { continue }
                let exp = le64d(c + 40) + 978_307_200  // секунды с 2001 года
                if let k = cookie(name: cstr(c + le32(c + 20)), value: cstr(c + le32(c + 28)), host: host,
                                  path: cstr(c + le32(c + 24)), expires: exp,
                                  secure: flags & 1 != 0, httpOnly: flags & 4 != 0, sameSite: nil) { res.append(k) }
            }
            pageStart += size
        }
        return res
    }
}

// MARK: - Проверка сайта: открываем его во встроенном окне и записываем, куда он ходит.

struct ProbeRow: Identifiable { let entry: String; let labels: [String]; let note: String; var checked: Bool; var id: String { entry } }

final class Probe: NSObject, ObservableObject, WKScriptMessageHandler, WKNavigationDelegate, NSWindowDelegate {
    static var current: Probe?
    let site: String
    let webView: WKWebView
    var window: NSWindow!
    @Published var temp = false  // сайт открыт разово: при закрытии окна вернётся под VPN
    @Published var hosts = Set<String>()
    @Published var ips = Set<String>()
    @Published var phase = 0  // 0 — смотрим сайт, 1 — анализ, 2 — выбор
    @Published var rows: [ProbeRow] = []
    @Published var status = ""
    @Published var loading = false
    @Published var loadNote = ""  // почему страница не открылась; пусто, пока всё идёт нормально
    private var stall: DispatchWorkItem?
    private let startURL: URL?
    private var triedWWW = false
    private var baseline = Set<String>()
    private var timer: Timer?

    static let collector = """
    (function(){
      const seen = new Set();
      function send(u){ try { const h = new URL(u, location.href).hostname;
        if (h && !seen.has(h)) { seen.add(h); window.webkit.messageHandlers.hosts.postMessage(h); } } catch(e){} }
      send(location.href);
      try { new PerformanceObserver(l => l.getEntries().forEach(e => send(e.name))).observe({type:'resource', buffered:true}); } catch(e){}
      setInterval(() => document.querySelectorAll('video,audio,source,iframe,img,script,link,embed').forEach(el => {
        ['src','currentSrc','href'].forEach(k => { const v = el[k]; if (typeof v === 'string' && v.startsWith('http')) send(v); });
      }), 1500);
    })();
    """

    init(site: String, url: String) {
        self.site = site
        startURL = URL(string: url)
        let cfg = WKWebViewConfiguration()
        cfg.websiteDataStore = .default()  // вход запоминается между проверками
        cfg.mediaTypesRequiringUserActionForPlayback = []
        cfg.preferences.isElementFullscreenEnabled = true
        cfg.userContentController.addUserScript(WKUserScript(source: Probe.collector, injectionTime: .atDocumentStart, forMainFrameOnly: false))
        webView = WKWebView(frame: .zero, configuration: cfg)
        webView.customUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15"
        super.init()
        cfg.userContentController.add(self, name: "hosts")
        webView.navigationDelegate = self
        baseline = Probe.webkitIPs()
        let store = cfg.websiteDataStore.httpCookieStore
        DispatchQueue.global().async {
            let (browser, cookies) = BrowserCookies.load(for: site)
            DispatchQueue.main.async {
                let g = DispatchGroup()
                for c in cookies { g.enter(); store.setCookie(c) { g.leave() } }
                g.notify(queue: .main) {
                    self.status = cookies.isEmpty ? "" : "Взял из \(browser) куки сайта: \(cookies.count)"
                    if let u = URL(string: url) { self.webView.load(URLRequest(url: u)) }
                }
            }
        }
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.pollConnections() }
    }

    static func open(site: String, url: String, temp: Bool = false) {
        current?.window?.close()
        let p = Probe(site: site, url: url)
        p.temp = temp
        let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1100, height: 780),
                         styleMask: [.titled, .closable, .resizable, .miniaturizable], backing: .buffered, defer: false)
        w.title = temp ? "\(site) без VPN" : "Проверка сайта \(site)"
        w.isReleasedWhenClosed = false
        w.contentView = NSHostingView(rootView: ProbeView(p: p))
        w.delegate = p
        w.center()
        p.window = w
        current = p
        NSApp.activate(ignoringOtherApps: true)
        w.makeKeyAndOrderFront(nil)
    }

    func windowWillClose(_ notification: Notification) {
        timer?.invalidate()
        stall?.cancel()
        webView.stopLoading()
        webView.configuration.userContentController.removeScriptMessageHandler(forName: "hosts")
        if Probe.current === self { Probe.current = nil }
        if temp { temp = false; Model.shared.endTemp() }
    }

    func userContentController(_ c: WKUserContentController, didReceive message: WKScriptMessage) {
        if let h = message.body as? String, h.contains(".") { hosts.insert(h.lowercased()) }
    }

    // Сайт уже идёт мимо VPN, и если напрямую он не отвечает, страница молча висит. Сначала пробуем адрес с www:
    // у голого домена бывают свои адреса, которые висят, пока www открывается (так было с twitch.tv). Потом говорим прямо.
    func webView(_ w: WKWebView, didStartProvisionalNavigation n: WKNavigation!) {
        loading = true; loadNote = ""
        stall?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self, self.loading else { return }
            if !self.triedWWW, w.url == nil || w.url == self.startURL, let u = self.startURL, let host = u.host,
               !host.hasPrefix("www."), var c = URLComponents(url: u, resolvingAgainstBaseURL: false) {
                self.triedWWW = true
                c.host = "www." + host
                if let alt = c.url { w.stopLoading(); w.load(URLRequest(url: alt)); return }
            }
            self.loadNote = "\(self.site) не отвечает напрямую, мимо VPN. Можно подождать ещё или попробовать снова. "
                + "Если сайт не открывается и в обычном браузере, без VPN он не работает: уберите его из списка."
        }
        stall = item
        DispatchQueue.main.asyncAfter(deadline: .now() + 8, execute: item)
    }

    func webView(_ w: WKWebView, didCommit n: WKNavigation!) { loading = false; loadNote = ""; stall?.cancel() }

    func webView(_ w: WKWebView, didFailProvisionalNavigation n: WKNavigation!, withError error: Error) { loadFailed(error) }
    func webView(_ w: WKWebView, didFail n: WKNavigation!, withError error: Error) { loadFailed(error) }

    /// Пока страница ни разу не открылась, у WebView нет адреса и reload() ничего не делает.
    func retry() {
        if let u = webView.url ?? startURL { webView.stopLoading(); webView.load(URLRequest(url: u)) }
    }

    private func loadFailed(_ error: Error) {
        guard (error as NSError).code != NSURLErrorCancelled else { return }  // отменили сами: идёт новая загрузка
        loading = false; stall?.cancel()
        loadNote = "\(site) не открылся напрямую, мимо VPN: \(error.localizedDescription)"
    }

    /// Удалённые IPv4-адреса сетевого процесса WebKit: так видно и то, что плеер качает мимо JS (HLS).
    static func webkitIPs() -> Set<String> {
        let out = sh("/usr/sbin/lsof", ["-nP", "+c", "0", "-i4"]).1
        var res = Set<String>()
        for line in out.split(separator: "\n") where line.hasPrefix("com.apple.WebKit.Networking") {
            guard let r = line.range(of: "->") else { continue }
            let rest = line[r.upperBound...].split(separator: " ").first ?? ""
            let parts = rest.split(separator: ":")
            if parts.count == 2, parts[1] != "53" { res.insert(String(parts[0])) }
        }
        return res
    }

    func pollConnections() {
        guard phase == 0 else { return }
        DispatchQueue.global().async {
            let now = Probe.webkitIPs().subtracting(self.baseline)
            DispatchQueue.main.async { self.ips.formUnion(now) }
        }
    }

    func analyze() {
        let items = Array(hosts) + Array(ips)
        guard !items.isEmpty else { status = "Страница ничего не загрузила: разбирать нечего."; return }
        phase = 1; status = "Ищу, кому принадлежат адреса…"
        timer?.invalidate()
        DispatchQueue.global().async {
            let (code, out) = sh("/usr/bin/python3", [scriptURL.path, "--cache", cacheURL.path, "--site", self.site, "--suggest"] + items)
            var rows: [ProbeRow] = []
            if code == 0, let line = out.split(separator: "\n").last, let data = line.data(using: .utf8),
               let arr = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]] {
                let known = Model.shared.tempSite?.name == self.site ? Model.shared.tempSite : Model.shared.sites.first { $0.name == self.site }
                let existing = Set(known?.extras ?? [])
                rows = arr.compactMap { d in
                    guard let e = d["entry"] as? String, !existing.contains(e) else { return nil }
                    return ProbeRow(entry: e, labels: d["labels"] as? [String] ?? [], note: d["note"] as? String ?? "",
                                    checked: d["checked"] as? Bool ?? false)
                }
            }
            DispatchQueue.main.async {
                self.rows = rows
                self.status = code != 0 ? "Не получилось разобрать адреса: \(out.suffix(300))"
                    : rows.isEmpty ? "Ничего нового: всё нужное уже в списке." : ""
                self.phase = 2
            }
        }
    }

    func commit() {
        let entries = rows.filter { $0.checked }.map { $0.entry }
        guard temp else { Model.shared.addExtras(site, entries); window.close(); return }
        // Разовый сайт: окно остаётся, страница перезагружается уже с новыми адресами мимо VPN.
        phase = 1; status = "Пускаю найденное мимо VPN…"
        Model.shared.addTempExtras(entries) { self.backToSite(reload: true) }
    }

    func backToSite(reload: Bool) {
        rows = []; status = ""; phase = 0
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.pollConnections() }
        if reload { webView.reload() }
    }

    func keep() { temp = false; Model.shared.keepTemp(); window.title = "Проверка сайта \(site)" }
}

struct WebViewBox: NSViewRepresentable {
    let view: WKWebView
    func makeNSView(context: Context) -> WKWebView { view }
    func updateNSView(_ v: WKWebView, context: Context) {}
}

struct ProbeView: View {
    @ObservedObject var p: Probe

    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 12) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(p.phase == 2 ? "Что добавить к \(p.site)" : p.temp ? "\(p.site) открыт без VPN на один раз" : "Покажите, что грузит \(p.site)").font(.headline)
                    Text(p.phase == 2 ? (p.temp ? "Отмеченное пойдёт мимо VPN, пока открыто это окно." : "Отмеченное пойдёт мимо VPN вместе с сайтом.")
                         : p.temp ? "В список он не попадёт: закроете окно, и сайт снова пойдёт через VPN. Если видео или картинки не грузятся, нажмите «Найти адреса»."
                         : "Зайдите туда, где не работает без этого шага: включите видео, откройте плеер. Потом нажмите «Найти адреса».")
                        .font(.callout).foregroundStyle(.secondary)
                }
                Spacer()
                if p.phase == 0 {
                    VStack(alignment: .trailing, spacing: 1) {
                        if !p.status.isEmpty { Text(p.status).font(.caption).foregroundStyle(.secondary) }
                        Text("найдено адресов: \(p.hosts.count + p.ips.count)").font(.caption).foregroundStyle(.secondary)
                    }
                    if p.loading { ProgressView().controlSize(.small) }
                    if p.temp {
                        Button("Оставить в списке") { p.keep() }.controlSize(.large)
                            .help("Сайт останется в списке и будет открываться мимо VPN всегда")
                        Button("Найти адреса") { p.analyze() }.controlSize(.large)
                            .disabled(p.hosts.isEmpty && p.ips.isEmpty)
                    } else {
                        Button("Найти адреса") { p.analyze() }.buttonStyle(.borderedProminent).controlSize(.large)
                            .disabled(p.hosts.isEmpty && p.ips.isEmpty)
                    }
                } else if p.phase == 1 {
                    ProgressView().controlSize(.small); Text(p.status).font(.callout)
                } else {
                    Button("Отмена") { if p.temp { p.backToSite(reload: false) } else { p.window.close() } }
                    Button("Добавить отмеченное") { p.commit() }.buttonStyle(.borderedProminent).controlSize(.large)
                        .disabled(!p.rows.contains { $0.checked })
                }
            }.padding(14)
            Divider()
            if p.phase == 2 {
                List {
                    if !p.status.isEmpty { Text(p.status).foregroundStyle(.secondary) }
                    ForEach($p.rows) { $r in
                        Toggle(isOn: $r.checked) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(r.entry).font(.body.monospaced())
                                Text(([r.note].filter { !$0.isEmpty } + [r.labels.prefix(4).joined(separator: ", ")
                                     + (r.labels.count > 4 ? " и ещё \(r.labels.count - 4)" : "")]).joined(separator: " · "))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }.toggleStyle(.checkbox)
                    }
                }
            } else {
                ZStack {
                    WebViewBox(view: p.webView)
                    if !p.loadNote.isEmpty {
                        VStack(spacing: 12) {
                            Image(systemName: "wifi.exclamationmark").font(.system(size: 34)).foregroundStyle(.secondary)
                            Text(p.loadNote).multilineTextAlignment(.center).frame(maxWidth: 460)
                            Button("Попробовать ещё раз") { p.retry() }
                        }
                        .padding(28)
                        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
                    }
                }
            }
        }
        .frame(minWidth: 700, minHeight: 500)
    }
}

/// Значок в строке меню: развилка, бледная, если служба выключена.
struct MenuIcon: View {
    @ObservedObject var m = Model.shared
    var body: some View {
        Image(systemName: "arrow.triangle.branch")
            .symbolRenderingMode(.hierarchical)
            .opacity(m.installed ? 1 : 0.5)
    }
}

// MARK: - Обновления: последний релиз на GitHub.

let updateRepo = "grigand96-hash/sites-no-vpn"

final class Updater: ObservableObject {
    static let shared = Updater()
    let current = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0"
    @Published var latest = ""          // версия последнего релиза, если она новее текущей
    @Published var state = ""           // что сейчас происходит или чем кончилось
    @Published var working = false
    @Published var auto = UserDefaults.standard.bool(forKey: "autoUpdate") {
        didSet { UserDefaults.standard.set(auto, forKey: "autoUpdate") }
    }
    private var asset: URL?
    private var timer: Timer?

    static func newer(_ a: String, than b: String) -> Bool {
        let x = a.split(separator: ".").map { Int($0) ?? 0 }, y = b.split(separator: ".").map { Int($0) ?? 0 }
        for i in 0..<max(x.count, y.count) {
            let l = i < x.count ? x[i] : 0, r = i < y.count ? y[i] : 0
            if l != r { return l > r }
        }
        return false
    }

    /// Проверка при запуске и раз в сутки.
    func start() {
        check(quiet: true)
        timer = Timer.scheduledTimer(withTimeInterval: 24 * 3600, repeats: true) { [weak self] _ in self?.check(quiet: true) }
    }

    func check(quiet: Bool) {
        guard !working else { return }
        working = true
        if !quiet { state = "Проверяю…" }
        var req = URLRequest(url: URL(string: "https://api.github.com/repos/\(updateRepo)/releases/latest")!)
        req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
        req.timeoutInterval = 20
        URLSession.shared.dataTask(with: req) { data, resp, err in
            var found = "", url: URL?, msg = ""
            if let data, (resp as? HTTPURLResponse)?.statusCode == 200,
               let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let tag = j["tag_name"] as? String {
                let v = tag.hasPrefix("v") ? String(tag.dropFirst()) : tag
                let zip = (j["assets"] as? [[String: Any]] ?? []).first {
                    ($0["name"] as? String ?? "").hasPrefix("SitesNoVPN-") && ($0["name"] as? String ?? "").hasSuffix(".zip")
                }
                if Updater.newer(v, than: self.current), let u = (zip?["browser_download_url"] as? String).flatMap(URL.init) {
                    found = v; url = u
                } else {
                    msg = "У вас последняя версия."
                }
            } else {
                msg = "Не удалось проверить обновления: " + (err?.localizedDescription ?? "GitHub не ответил.")
            }
            DispatchQueue.main.async {
                self.working = false
                self.latest = found; self.asset = url
                if !quiet || !found.isEmpty { self.state = found.isEmpty ? msg : "" }
                if !found.isEmpty && self.auto { self.install() }
            }
        }.resume()
    }

    /// Скачивает архив релиза, проверяет, что внутри это же приложение нужной версии с целой подписью,
    /// подменяет им текущее и перезапускается.
    func install() {
        guard let asset, !working, !latest.isEmpty else { return }
        let want = latest
        working = true; state = "Скачиваю \(want)…"
        URLSession.shared.downloadTask(with: asset) { file, resp, err in
            let fail: (String) -> Void = { m in DispatchQueue.main.async { self.working = false; self.state = "Не удалось обновить: " + m } }
            guard let file, (resp as? HTTPURLResponse)?.statusCode == 200 else { return fail(err?.localizedDescription ?? "архив не скачался.") }
            let fm = FileManager.default
            let dir = fm.temporaryDirectory.appendingPathComponent("sites-no-vpn-update-\(UUID().uuidString)")
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
            guard sh("/usr/bin/ditto", ["-x", "-k", file.path, dir.path]).0 == 0,
                  let name = (try? fm.contentsOfDirectory(atPath: dir.path))?.first(where: { $0.hasSuffix(".app") }) else { return fail("архив не распаковался.") }
            let new = dir.appendingPathComponent(name)
            let info = NSDictionary(contentsOf: new.appendingPathComponent("Contents/Info.plist"))
            guard info?["CFBundleIdentifier"] as? String == Bundle.main.bundleIdentifier,
                  info?["CFBundleShortVersionString"] as? String == want else { return fail("в архиве другое приложение или версия.") }
            guard sh("/usr/bin/codesign", ["--verify", "--deep", "--strict", new.path]).0 == 0 else { return fail("подпись приложения повреждена.") }
            let here = Bundle.main.bundleURL
            do { _ = try fm.replaceItemAt(here, withItemAt: new) } catch { return fail("нет прав заменить приложение в «\(here.deletingLastPathComponent().lastPathComponent)».") }
            try? fm.removeItem(at: dir)
            DispatchQueue.main.async {
                self.state = "Перезапускаюсь…"
                let p = Process()
                p.executableURL = URL(fileURLWithPath: "/bin/sh")
                p.arguments = ["-c", "sleep 1; /usr/bin/open \"$0\"", here.path]
                try? p.run()
                NSApp.terminate(nil)
            }
        }.resume()
    }
}

/// Обычное окно с тем же содержимым: нужно, когда значок в строке меню скрыт.
enum MainWindow {
    static var window: NSWindow?
    static func show() {
        if window == nil {
            let w = NSWindow(contentRect: .zero, styleMask: [.titled, .closable], backing: .buffered, defer: false)
            w.contentView = NSHostingView(rootView: ContentView())
            w.title = "Сайты без VPN"; w.isReleasedWhenClosed = false; w.center()
            w.collectionBehavior = .moveToActiveSpace
            window = w
        }
        NSApp.activate(ignoringOtherApps: true); window?.makeKeyAndOrderFront(nil)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ n: Notification) {
        Updater.shared.start()
        DispatchQueue.main.async { Model.shared.cleanupTemp() }
        // При автозапуске окно не показываем, только когда приложение открыл человек.
        let ev = NSAppleEventManager.shared().currentAppleEvent
        let atLogin = ev?.eventID == AEEventID(kAEOpenApplication)
            && ev?.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue == OSType(keyAELaunchedAsLogInItem)
        if Model.shared.hideIcon && !atLogin { DispatchQueue.main.async { MainWindow.show() } }
    }

    /// Выходим с открытым разовым окном: возвращаем сайт под VPN отдельным процессом, он переживёт приложение.
    func applicationWillTerminate(_ n: Notification) {
        guard FileManager.default.fileExists(atPath: tempURL.path) else { return }
        try? FileManager.default.removeItem(at: tempURL)
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/python3"); p.arguments = resolverArgs
        p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
        try? p.run()
    }

    /// Повторный запуск уже работающего приложения (Finder, Spotlight).
    func applicationShouldHandleReopen(_ app: NSApplication, hasVisibleWindows: Bool) -> Bool {
        MainWindow.show()
        return false
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ app: NSApplication) -> Bool { false }
}

@main
struct SitesApp: App {
    // Для разработки: `open -a "Сайты без VPN" --args --window` показывает то же окно отдельно.
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @ObservedObject var m = Model.shared
    init() {
        // Для разработки: `SitesNoVPN --cookies example.com` печатает, из какого браузера и сколько куки нашлось.
        if let i = CommandLine.arguments.firstIndex(of: "--cookies"), i + 1 < CommandLine.arguments.count {
            let (b, c) = BrowserCookies.load(for: CommandLine.arguments[i + 1])
            print("\(b.isEmpty ? "нигде" : b): \(c.count)")
            exit(0)
        }
        guard CommandLine.arguments.contains("--window") else { return }
        DispatchQueue.main.async {
            MainWindow.show()
            guard let w = MainWindow.window else { return }
            // SITES_NO_VPN_SNAPSHOT=файл.png — сохранить снимок окна (для README).
            if let out = ProcessInfo.processInfo.environment["SITES_NO_VPN_SNAPSHOT"] {
                DispatchQueue.main.asyncAfter(deadline: .now() + 4) {
                    guard let v = w.contentView, let rep = v.bitmapImageRepForCachingDisplay(in: v.bounds) else { return }
                    v.cacheDisplay(in: v.bounds, to: rep)
                    try? rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: out))
                    NSApp.terminate(nil)
                }
            }
        }
    }
    var body: some Scene {
        MenuBarExtra(isInserted: Binding(get: { !m.hideIcon }, set: { if m.hideIcon == $0 { m.hideIcon = !$0 } })) {
            ContentView()
        } label: {
            MenuIcon()
        }
        .menuBarExtraStyle(.window)

    }
}
