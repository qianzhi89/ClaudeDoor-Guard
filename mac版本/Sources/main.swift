import Cocoa

final class AppDelegate: NSObject, NSApplicationDelegate {
    private var controller: LauncherController?
    private let activateNotifName = Notification.Name("com.claudedoor.guard.activate")

    func applicationDidFinishLaunching(_ notification: Notification) {
        // Single-instance check: activate existing instance if already open
        if let myId = Bundle.main.bundleIdentifier {
            let others = NSRunningApplication.runningApplications(withBundleIdentifier: myId)
                .filter { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier }
            if let existing = others.first {
                existing.activate(options: [.activateIgnoringOtherApps])
                DistributedNotificationCenter.default().post(name: activateNotifName, object: nil)
                NSApp.terminate(nil)
                return
            }
        }

        DistributedNotificationCenter.default().addObserver(
            self,
            selector: #selector(handleExternalActivate),
            name: activateNotifName,
            object: nil
        )

        let ctrl = LauncherController()
        controller = ctrl
        ctrl.showAndStartScan()
    }

    @objc private func handleExternalActivate() {
        controller?.window.deminiaturize(nil)
        controller?.window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return true
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.regular)
let delegate = AppDelegate()
app.delegate = delegate
app.run()
