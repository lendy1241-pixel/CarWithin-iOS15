import Foundation
import Darwin

/// Read-only helper that checks whether a classic Bluetooth device matching the vehicle's
/// Wi-Fi SSID (e.g. `ZEEHO-18770e`) is currently connected, using Apple's private
/// `BluetoothManager.framework` (granted via `com.apple.bluetooth.system` on TrollStore).
/// Never triggers false disconnects when the framework is unavailable or the device is unpaired.
final class BluetoothPresenceMonitor {
    static let shared = BluetoothPresenceMonitor()

    enum Presence: Equatable {
        case connected
        case disconnected
        case unavailable
    }

    private var initialized = false
    private var manager: NSObject?

    private init() {}

    private func ensureInitialized() -> NSObject? {
        if initialized { return manager }
        initialized = true
        _ = dlopen("/System/Library/PrivateFrameworks/BluetoothManager.framework/BluetoothManager", RTLD_NOW)
        guard let cls = NSClassFromString("BluetoothManager") as? NSObject.Type else { return nil }
        let sel = NSSelectorFromString("sharedInstance")
        guard cls.responds(to: sel),
              let instance = cls.perform(sel)?.takeUnretainedValue() as? NSObject else {
            return nil
        }
        manager = instance
        return instance
    }

    func presence(named targetName: String) -> Presence {
        let trimmed = targetName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let manager = ensureInitialized() else { return .unavailable }
        guard let powered = boolValue(manager, selector: "powered"), powered else {
            return .unavailable
        }

        let connectedSel = NSSelectorFromString("connectedDevices")
        if manager.responds(to: connectedSel),
           let connected = manager.perform(connectedSel)?.takeUnretainedValue() as? [NSObject] {
            for dev in connected {
                if let name = stringValue(dev, selector: "name"),
                   name.caseInsensitiveCompare(trimmed) == .orderedSame {
                    return .connected
                }
            }
        }

        let pairedSel = NSSelectorFromString("pairedDevices")
        guard manager.responds(to: pairedSel),
              let paired = manager.perform(pairedSel)?.takeUnretainedValue() as? [NSObject],
              !paired.isEmpty else {
            return .unavailable
        }

        var matchedPaired = false
        for dev in paired {
            guard let name = stringValue(dev, selector: "name"),
                  name.caseInsensitiveCompare(trimmed) == .orderedSame else { continue }
            matchedPaired = true
            if boolValue(dev, selector: "connected") == true {
                return .connected
            }
        }

        // Only report `.disconnected` when the device is actually known in system pairedDevices;
        // otherwise return `.unavailable` so we never falsely treat an unpaired device as powered off.
        return matchedPaired ? .disconnected : .unavailable
    }

    private func stringValue(_ object: NSObject, selector name: String) -> String? {
        let sel = NSSelectorFromString(name)
        guard object.responds(to: sel) else { return nil }
        return object.perform(sel)?.takeUnretainedValue() as? String
    }

    private func boolValue(_ object: NSObject, selector name: String) -> Bool? {
        let sel = NSSelectorFromString(name)
        guard object.responds(to: sel) else { return nil }
        typealias Fn = @convention(c) (NSObject, Selector) -> UInt8
        let imp = object.method(for: sel)
        return unsafeBitCast(imp, to: Fn.self)(object, sel) != 0
    }
}
