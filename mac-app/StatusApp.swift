// A small AppKit app with one window and a Dock badge.
//
// The window shows the status page that the monitor writes after every
// run. The Dock badge is made from the monitor's summary file. The app
// reads local files only and never uses the network.
//
// Build it with build.sh. To check it where the screen cannot be read:
//
//   <app>/Contents/MacOS/<executable> --snapshot <png path>
//       [--width W] [--height H] [--now <unix seconds>]

import AppKit
import WebKit

// MARK: - Names

/// Short name of the monitor. The state folder, the environment variable
/// and the install hint are all made from it.
let shortName = "tsd-defense"

/// Name shown in the title bar, the menus and the Dock.
let displayName = "TSD Defense"

/// Environment variable that names another state folder, TSD_DEFENSE_HOME.
let homeVariable = shortName.uppercased().replacingOccurrences(of: "-", with: "_") + "_HOME"

let missingPageMessage = "No status page yet. Run `\(shortName) install`, then open this again."
let blockedPageMessage = "The page is not shown because the network block could not be set up."

// MARK: - Timing

let pageCheckSeconds: TimeInterval = 15
let badgeCheckSeconds: TimeInterval = 60
let staleAfterSeconds: TimeInterval = 2 * 60 * 60
let graceSeconds: TimeInterval = 20 * 60

// MARK: - Files

/// The folder the monitor writes into.
func stateFolder() -> URL {
    if let named = ProcessInfo.processInfo.environment[homeVariable], !named.isEmpty {
        let path = (named as NSString).expandingTildeInPath
        return URL(fileURLWithPath: path, isDirectory: true).standardizedFileURL
    }
    let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
    return support.appendingPathComponent(shortName, isDirectory: true)
}

/// Size and change time of a file. Two stamps differ after a rewrite.
struct FileStamp: Equatable {
    let seconds: Int
    let nanoseconds: Int
    let size: Int64

    /// Nil when the path is missing or is not a regular file.
    init?(_ url: URL) {
        var info = stat()
        guard stat(url.path, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { return nil }
        seconds = info.st_mtimespec.tv_sec
        nanoseconds = info.st_mtimespec.tv_nsec
        size = info.st_size
    }
}

/// Prints a line to standard error and exits.
func stop(_ code: Int32, _ message: String) -> Never {
    FileHandle.standardError.write(Data("\(message)\n".utf8))
    exit(code)
}

// MARK: - Badge

/// The fields of status.json that the badge needs.
struct Summary: Decodable {
    let at: Double
    let urgent: Int
    let waiting: Int
    let configErrors: Int

    enum CodingKeys: String, CodingKey {
        case at, urgent, waiting
        case configErrors = "config_errors"
    }
}

/// Text for the Dock badge, or nil for no badge.
///
/// "!" means the summary is missing, unreadable, reports config errors,
/// or is more than two hours old. `graceOver` is false for a while after
/// launch and after each wake. In that time an old file is expected,
/// because the monitor is about to catch up, and it gets no badge.
func badgeText(folder: URL, now: TimeInterval, graceOver: Bool) -> String? {
    let file = folder.appendingPathComponent("status.json")
    let counts = 0...999_999
    guard let stamp = FileStamp(file), stamp.size <= 1_000_000,
          let data = try? Data(contentsOf: file),
          let summary = try? JSONDecoder().decode(Summary.self, from: data),
          counts.contains(summary.urgent), counts.contains(summary.waiting)
    else { return "!" }

    if summary.configErrors > 0 { return "!" }
    if now - summary.at > staleAfterSeconds { return graceOver ? "!" : nil }
    let open = summary.urgent + summary.waiting
    return open > 0 ? String(open) : nil
}

// MARK: - Network block

/// Content rules that block every load except local files. The status
/// page already forbids outside requests. These rules make the app hold
/// to the same thing for whatever page it is given.
let localOnlyRules = """
[{"trigger": {"url-filter": ".*"}, "action": {"type": "block"}},
 {"trigger": {"url-filter": "^file:"}, "action": {"type": "ignore-previous-rules"}}]
"""

/// Script that stops a click on any link that leaves the page, and stops
/// any form from being sent. Links to a place within the page still work.
/// When WebKit sees a click on an outside link it opens a connection to
/// that host before it asks whether to follow the link. Stopping the
/// click in the page means WebKit never sees it. The script runs in its
/// own world, so the page cannot switch it off.
let stayOnPageScript = """
function stay(event) {
    const link = event.composedPath().find(node => /^(a|area)$/i.test(node.localName || ""));
    if (!link) { return; }
    const target = link.getAttribute("href") ?? link.getAttributeNS("http://www.w3.org/1999/xlink", "href");
    let samePage = false;
    try {
        samePage = target !== null
            && !link.hasAttribute("target") && !link.hasAttribute("download")
            && new URL(target, document.baseURI).href.split("#")[0] === location.href.split("#")[0];
    } catch (error) {}
    if (!samePage) { event.preventDefault(); }
}
addEventListener("click", stay, true);
addEventListener("auxclick", stay, true);
addEventListener("submit", event => event.preventDefault(), true);
"""

@MainActor private var compiledRules: WKContentRuleList?

/// Hands over the compiled rules, building them on first use.
/// Nil means they could not be built.
@MainActor
func withLocalOnlyRules(_ body: @escaping @MainActor (WKContentRuleList?) -> Void) {
    if let compiledRules {
        body(compiledRules)
        return
    }
    WKContentRuleListStore.default().compileContentRuleList(
        forIdentifier: "\(shortName)-local-only",
        encodedContentRuleList: localOnlyRules
    ) { rules, _ in
        compiledRules = rules
        body(rules)
    }
}

// MARK: - Page

/// The web view. Its context menu is cut down to Copy and Reload, so no
/// menu item can search the web, share text or open another window.
final class PageView: WKWebView {
    override func willOpenMenu(_ menu: NSMenu, with event: NSEvent) {
        super.willOpenMenu(menu, with: event)
        let kept = ["WKMenuItemIdentifierCopy", "WKMenuItemIdentifierReload"]
        for item in menu.items where !kept.contains(item.identifier?.rawValue ?? "") {
            menu.removeItem(item)
        }
    }
}

/// One web view that can show the status page and nothing else.
@MainActor
final class Page: NSObject, WKNavigationDelegate {
    let view: PageView
    var onFinish: (() -> Void)?
    var onFail: ((String) -> Void)?

    private let file: URL
    private let folder: URL
    private let filePath: String
    private var ownLoad: WKNavigation?
    private var savedScroll: [Double]?

    init(file: URL, folder: URL, rules: WKContentRuleList, size: NSSize) {
        self.file = file
        self.folder = folder
        filePath = file.resolvingSymlinksInPath().path

        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        configuration.defaultWebpagePreferences.allowsContentJavaScript = true
        configuration.preferences.javaScriptCanOpenWindowsAutomatically = false
        // Peer connections reach the network without passing the content
        // rules, so they are switched off where WebKit has the switch.
        if configuration.preferences.responds(to: Selector(("_setPeerConnectionEnabled:"))) {
            configuration.preferences.setValue(false, forKey: "peerConnectionEnabled")
        }
        configuration.userContentController.add(rules)
        configuration.userContentController.addUserScript(WKUserScript(
            source: stayOnPageScript, injectionTime: .atDocumentStart,
            forMainFrameOnly: false, in: .defaultClient))

        view = PageView(frame: NSRect(origin: .zero, size: size), configuration: configuration)
        super.init()
        view.navigationDelegate = self
        view.allowsLinkPreview = false
        view.autoresizingMask = [.width, .height]

        // Keep the view clear until the page paints. The window colour
        // shows through, so dark mode gets no white flash.
        if view.responds(to: Selector(("_setDrawsBackground:"))) {
            view.setValue(false, forKey: "drawsBackground")
        }
    }

    func load() {
        ownLoad = view.loadFileURL(file, allowingReadAccessTo: folder)
    }

    /// Loads the file again and puts the scroll position back afterwards.
    func reload() {
        view.evaluateJavaScript("[window.scrollX, window.scrollY]") { [weak self] result, _ in
            guard let self else { return }
            self.savedScroll = result as? [Double]
            self.ownLoad = self.view.reload()
        }
    }

    /// True for a main frame navigation to the status file itself.
    /// A fragment change within the page passes, because the path is the same.
    private func isStatusPage(_ action: WKNavigationAction) -> Bool {
        guard action.targetFrame?.isMainFrame == true,
              let url = action.request.url, url.isFileURL
        else { return false }
        return url.resolvingSymlinksInPath().path == filePath
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction,
        decisionHandler: @escaping @MainActor @Sendable (WKNavigationActionPolicy) -> Void
    ) {
        decisionHandler(isStatusPage(navigationAction) ? .allow : .cancel)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        if let scroll = savedScroll, scroll.count == 2 {
            webView.evaluateJavaScript("window.scrollTo(\(scroll[0]), \(scroll[1]))", completionHandler: nil)
        }
        savedScroll = nil
        onFinish?()
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        failed(navigation, error)
    }

    func webView(
        _ webView: WKWebView,
        didFailProvisionalNavigation navigation: WKNavigation!,
        withError error: Error
    ) {
        failed(navigation, error)
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        onFail?("The page process stopped.")
    }

    /// Only a failed load of the status file counts. WebKit also reports
    /// navigations that were refused, and those leave the page as it is.
    private func failed(_ navigation: WKNavigation?, _ error: Error) {
        if let navigation, navigation === ownLoad {
            onFail?(error.localizedDescription)
        }
    }
}

// MARK: - Window

/// The one window. It owns the web view while the window is open and
/// lets it go when the window closes.
@MainActor
final class StatusWindow: NSObject, NSWindowDelegate, NSMenuItemValidation {
    private let folder: URL
    private let file: URL
    private var window: NSWindow?
    private var page: Page?
    private var shown: FileStamp?
    private var message: String?
    private var timer: Timer?

    private var isOpen: Bool { timer != nil }

    init(folder: URL) {
        self.folder = folder
        file = folder.appendingPathComponent("status.html")
    }

    /// Opens the window, or brings it forward when it is already open.
    func show() {
        let window = self.window ?? makeWindow()
        self.window = window
        if timer == nil {
            let timer = Timer(
                timeInterval: pageCheckSeconds, target: self,
                selector: #selector(check), userInfo: nil, repeats: true)
            timer.tolerance = 2
            RunLoop.main.add(timer, forMode: .common)
            self.timer = timer
        }
        refresh(force: false)
        if window.isMiniaturized {
            window.deminiaturize(nil)
        }
        window.makeKeyAndOrderFront(nil)
    }

    @objc func reloadPage(_ sender: Any?) {
        if isOpen {
            refresh(force: true)
        }
    }

    func validateMenuItem(_ menuItem: NSMenuItem) -> Bool {
        isOpen
    }

    func windowWillClose(_ notification: Notification) {
        timer?.invalidate()
        timer = nil
        dropPage()
        message = nil
        window?.contentView?.subviews.forEach { $0.removeFromSuperview() }
    }

    private func makeWindow() -> NSWindow {
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 1200, height: 860),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered, defer: true)
        window.title = displayName
        window.contentMinSize = NSSize(width: 720, height: 480)
        window.isReleasedWhenClosed = false
        window.isRestorable = false
        window.tabbingMode = .disallowed
        // This colour follows the light or dark appearance. It is what
        // shows until the page has painted.
        window.backgroundColor = .windowBackgroundColor
        window.delegate = self
        window.center()
        window.setFrameAutosaveName("\(shortName)-status")
        return window
    }

    @objc private func check() {
        refresh(force: false)
    }

    /// Shows the page when the file exists and the message when it does
    /// not. A changed file is loaded again. With `force`, so is an
    /// unchanged one.
    private func refresh(force: Bool) {
        guard let stamp = FileStamp(file) else {
            dropPage()
            show(message: missingPageMessage)
            return
        }
        if let page {
            if force || stamp != shown {
                shown = stamp
                page.reload()
            }
            return
        }
        withLocalOnlyRules { [weak self] rules in
            guard let self, let window = self.window, self.isOpen, self.page == nil else { return }
            guard let rules else {
                self.show(message: blockedPageMessage)
                return
            }
            let page = Page(
                file: self.file, folder: self.folder, rules: rules,
                size: window.contentLayoutRect.size)
            // After a failed load, start over at the next check.
            page.onFail = { [weak self] _ in self?.dropPage() }
            self.page = page
            self.shown = stamp
            self.message = nil
            self.setContent(page.view)
            window.makeFirstResponder(page.view)
            page.load()
        }
    }

    private func show(message text: String) {
        guard message != text else { return }
        message = text

        let label = NSTextField(wrappingLabelWithString: text)
        label.alignment = .center
        label.font = .systemFont(ofSize: 15)
        label.textColor = .secondaryLabelColor
        label.translatesAutoresizingMaskIntoConstraints = false

        let holder = NSView()
        holder.addSubview(label)
        NSLayoutConstraint.activate([
            label.centerXAnchor.constraint(equalTo: holder.centerXAnchor),
            label.centerYAnchor.constraint(equalTo: holder.centerYAnchor),
            label.widthAnchor.constraint(lessThanOrEqualTo: holder.widthAnchor, constant: -80),
        ])
        setContent(holder)
    }

    private func setContent(_ view: NSView) {
        guard let content = window?.contentView else { return }
        content.subviews.forEach { $0.removeFromSuperview() }
        view.frame = content.bounds
        view.autoresizingMask = [.width, .height]
        content.addSubview(view)
    }

    /// Lets the web view go, which also ends its helper processes.
    private func dropPage() {
        guard let page else { return }
        page.view.navigationDelegate = nil
        page.view.removeFromSuperview()
        self.page = nil
        shown = nil
    }
}

// MARK: - App

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate {
    private let folder = stateFolder()
    private lazy var statusWindow = StatusWindow(folder: folder)
    private var graceStart = Date()

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSWindow.allowsAutomaticWindowTabbing = false
        NSApp.mainMenu = makeMenus()
        statusWindow.show()
        updateBadge()

        let timer = Timer(
            timeInterval: badgeCheckSeconds, target: self,
            selector: #selector(updateBadge), userInfo: nil, repeats: true)
        timer.tolerance = 10
        RunLoop.main.add(timer, forMode: .common)

        NSWorkspace.shared.notificationCenter.addObserver(
            self, selector: #selector(didWake),
            name: NSWorkspace.didWakeNotification, object: nil)
    }

    /// Closing the window keeps the app running, so the badge stays.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    /// A click on the Dock icon opens the window again.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows: Bool) -> Bool {
        statusWindow.show()
        return false
    }

    func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
        true
    }

    @objc private func updateBadge() {
        let graceOver = Date().timeIntervalSince(graceStart) >= graceSeconds
        NSApp.dockTile.badgeLabel = badgeText(
            folder: folder, now: Date().timeIntervalSince1970, graceOver: graceOver)
    }

    /// The monitor catches up shortly after a wake, so the grace period
    /// starts again.
    @objc private func didWake(_ notification: Notification) {
        graceStart = Date()
        updateBadge()
    }

    private func makeMenus() -> NSMenu {
        let bar = NSMenu()

        func menu(_ title: String) -> NSMenu {
            let menu = NSMenu(title: title)
            let item = NSMenuItem(title: title, action: nil, keyEquivalent: "")
            item.submenu = menu
            bar.addItem(item)
            return menu
        }

        let app = menu(displayName)
        app.addItem(
            withTitle: "About \(displayName)",
            action: #selector(NSApplication.orderFrontStandardAboutPanel(_:)), keyEquivalent: "")
        app.addItem(.separator())
        app.addItem(
            withTitle: "Hide \(displayName)",
            action: #selector(NSApplication.hide(_:)), keyEquivalent: "h")
        let hideOthers = app.addItem(
            withTitle: "Hide Others",
            action: #selector(NSApplication.hideOtherApplications(_:)), keyEquivalent: "h")
        hideOthers.keyEquivalentModifierMask = [.command, .option]
        app.addItem(
            withTitle: "Show All",
            action: #selector(NSApplication.unhideAllApplications(_:)), keyEquivalent: "")
        app.addItem(.separator())
        app.addItem(
            withTitle: "Quit \(displayName)",
            action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")

        // Copy and Select All go to the web view, so page text can be copied.
        let edit = menu("Edit")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")

        let view = menu("View")
        let reload = view.addItem(
            withTitle: "Reload",
            action: #selector(StatusWindow.reloadPage(_:)), keyEquivalent: "r")
        reload.target = statusWindow

        let window = menu("Window")
        window.addItem(
            withTitle: "Minimize",
            action: #selector(NSWindow.performMiniaturize(_:)), keyEquivalent: "m")
        window.addItem(
            withTitle: "Close",
            action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        NSApp.windowsMenu = window

        return bar
    }
}

// MARK: - Snapshot mode

struct Options {
    var snapshot: String?
    var width = 1200.0
    var height = 860.0
    var now: TimeInterval?

    /// Reads the command line. Words that do not start with "--" are left
    /// alone, because AppKit takes some arguments of its own.
    init(_ words: [String]) {
        var words = words.makeIterator()
        var sizeOrClockGiven = false

        func number(_ name: String, in range: ClosedRange<Double>) -> Double {
            guard let word = words.next(), let value = Double(word), range.contains(value) else {
                Options.usage("\(name) needs a number from \(Int(range.lowerBound)) to \(Int(range.upperBound)).")
            }
            return value
        }

        while let word = words.next() {
            switch word {
            case "--snapshot":
                guard let path = words.next(), !path.isEmpty else {
                    Options.usage("--snapshot needs a path for the PNG.")
                }
                snapshot = path
            case "--width":
                width = number(word, in: 100...10_000)
                sizeOrClockGiven = true
            case "--height":
                height = number(word, in: 100...10_000)
                sizeOrClockGiven = true
            case "--now":
                now = number(word, in: 0...99_999_999_999)
                sizeOrClockGiven = true
            default:
                if word.hasPrefix("--") {
                    Options.usage("Unknown option \(word).")
                }
            }
        }
        if sizeOrClockGiven && snapshot == nil {
            Options.usage("--width, --height and --now go with --snapshot.")
        }
    }

    static func usage(_ problem: String) -> Never {
        let name = (CommandLine.arguments[0] as NSString).lastPathComponent
        stop(2, """
            \(problem)
            usage: \(name) [--snapshot <png path> [--width W] [--height H] [--now <unix seconds>]]
            """)
    }
}

/// Draws the page into a PNG without showing a window, prints the badge
/// text and exits. For a snapshot the grace period counts as over.
@MainActor
final class Snapshot {
    private let options: Options
    private let output: URL
    private let folder = stateFolder()
    private var page: Page?
    private var window: NSWindow?

    init(_ options: Options) {
        self.options = options
        output = URL(fileURLWithPath: options.snapshot ?? "")
    }

    func start() {
        let file = folder.appendingPathComponent("status.html")
        guard FileStamp(file) != nil else {
            stop(1, missingPageMessage)
        }
        let size = NSSize(width: options.width, height: options.height)

        withLocalOnlyRules { [self] rules in
            guard let rules else {
                stop(2, blockedPageMessage)
            }
            let page = Page(file: file, folder: folder, rules: rules, size: size)
            page.onFinish = { [self] in capture() }
            page.onFail = { stop(2, "The page did not load. \($0)") }

            // The window is never put on screen. It gives the web view a
            // place to lay out and draw.
            let window = NSWindow(
                contentRect: NSRect(origin: .zero, size: size),
                styleMask: .borderless, backing: .buffered, defer: false)
            window.contentView?.addSubview(page.view)

            self.page = page
            self.window = window
            page.load()
        }

        Timer.scheduledTimer(withTimeInterval: 30, repeats: false) { _ in
            stop(2, "The page did not finish loading in 30 seconds.")
        }
    }

    private func capture() {
        guard let page else { return }
        page.onFinish = nil
        page.view.takeSnapshot(with: nil) { [self] image, error in
            guard let image,
                  let tiff = image.tiffRepresentation,
                  let bitmap = NSBitmapImageRep(data: tiff),
                  let png = bitmap.representation(using: .png, properties: [:])
            else {
                stop(2, "The snapshot could not be taken. \(error?.localizedDescription ?? "")")
            }
            do {
                try png.write(to: output)
            } catch {
                stop(2, "The PNG could not be written. \(error.localizedDescription)")
            }
            let now = options.now ?? Date().timeIntervalSince1970
            print("badge: \(badgeText(folder: folder, now: now, graceOver: true) ?? "none")")
            exit(0)
        }
    }
}

// MARK: - Start

@main
enum Main {
    @MainActor
    static func main() {
        let options = Options(Array(CommandLine.arguments.dropFirst()))

        // Nothing is typed in this app, so the Edit menu does not need
        // the dictation and emoji items that AppKit would add.
        UserDefaults.standard.register(defaults: [
            "NSDisabledDictationMenuItem": true,
            "NSDisabledCharacterPaletteMenuItem": true,
        ])

        let app = NSApplication.shared
        if options.snapshot != nil {
            app.setActivationPolicy(.prohibited)
            let snapshot = Snapshot(options)
            snapshot.start()
            withExtendedLifetime(snapshot) { app.run() }
        } else {
            let delegate = AppDelegate()
            app.delegate = delegate
            withExtendedLifetime(delegate) { app.run() }
        }
    }
}
