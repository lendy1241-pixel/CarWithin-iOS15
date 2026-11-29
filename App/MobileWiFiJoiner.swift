import Foundation
import Darwin

/// Uses Apple's private MobileWiFi.framework (the same C API iOS Settings uses)
/// to scan and associate to a Wi-Fi network without NEHotspotConfigurationManager.
/// Requires `com.apple.wifi.manager-access` (preserved via TrollStore).
final class MobileWiFiJoiner {
    static let shared = MobileWiFiJoiner()

    enum JoinOutcome {
        case associated(alreadyConnected: Bool)
        case unavailable(String)
        case failed(String)
    }

    private typealias ScanCallback = @convention(c) (
        UnsafeRawPointer?, UnsafeRawPointer?, Int32, UnsafeMutableRawPointer?
    ) -> Void
    private typealias AssociateCallback = @convention(c) (
        UnsafeRawPointer?, UnsafeRawPointer?, UnsafeRawPointer?, Int32, UnsafeMutableRawPointer?
    ) -> Void

    private var lib: UnsafeMutableRawPointer?
    private var manager: UnsafeMutableRawPointer?
    private var devices: CFArray?
    private var device: UnsafeRawPointer?
    private var deviceName: String = "en0"
    private var setupError: String?
    private var initialized = false

    // Strong references kept alive while async MobileWiFi callbacks reference their elements.
    private var lastScanResults: CFArray?
    private var lastKnownNetworks: CFArray?
    private var retainedCopy: AnyObject?

    private let maxRounds = 4
    private var currentRound = 0
    private var triedPasswordFallback = false
    private var activeAttemptID: UInt64 = 0
    private var activeTargetSSID: String = ""
    private var activePassword: String = ""
    private var activeLog: ((String) -> Void)?
    private var activeCompletion: ((JoinOutcome) -> Void)?
    private var activeTimeoutWork: DispatchWorkItem?
    private var retryWork: DispatchWorkItem?
    private var activeScannedRef: UnsafeRawPointer?

    private init() {}

    private func ensureInitialized() -> Bool {
        if initialized { return manager != nil && device != nil }
        initialized = true

        guard let handle = dlopen("/System/Library/PrivateFrameworks/MobileWiFi.framework/MobileWiFi", RTLD_NOW) else {
            let reason = dlerror().map { String(cString: $0) } ?? "dlopen returned nil"
            setupError = "MobileWiFi.framework 加载失败：\(reason)"
            return false
        }
        lib = handle

        guard let create = sym("WiFiManagerClientCreate",
                               (@convention(c) (CFAllocator?, Int32) -> UnsafeMutableRawPointer?).self) else {
            setupError = "未找到符号 WiFiManagerClientCreate"
            return false
        }
        guard let mgr = create(kCFAllocatorDefault, 0) else {
            setupError = "WiFiManagerClientCreate 返回空（权限未生效或沙盒受限）"
            return false
        }
        manager = mgr

        sym("WiFiManagerClientScheduleWithRunLoop",
            (@convention(c) (UnsafeMutableRawPointer, CFRunLoop, CFString) -> Void).self)?(
                mgr, CFRunLoopGetMain(), CFRunLoopMode.defaultMode.rawValue)

        guard let copyDevices = sym("WiFiManagerClientCopyDevices",
                                    (@convention(c) (UnsafeMutableRawPointer) -> UnsafeRawPointer?).self),
              let rawDevices = copyDevices(mgr) else {
            setupError = "WiFiManagerClientCopyDevices 返回空（可能缺少 com.apple.wifi.manager-access）"
            return false
        }
        let array = Unmanaged<CFArray>.fromOpaque(rawDevices).takeRetainedValue()
        devices = array
        let count = CFArrayGetCount(array)
        guard count > 0 else {
            setupError = "未检测到任何 Wi-Fi 网卡设备"
            return false
        }

        // Prefer en0 when multiple interfaces exist.
        var chosen: UnsafeRawPointer?
        var chosenName = "en0"
        for i in 0..<count {
            guard let dev = CFArrayGetValueAtIndex(array, i) else { continue }
            let name = interfaceName(of: dev) ?? "dev\(i)"
            if chosen == nil {
                chosen = dev
                chosenName = name
            }
            if name == "en0" {
                chosen = dev
                chosenName = name
                break
            }
        }
        device = chosen
        deviceName = chosenName
        if device == nil {
            setupError = "无法获取有效的 Wi-Fi 设备句柄"
            return false
        }
        return true
    }

    /// Returns currently associated Wi-Fi SSID via MobileWiFi (no Location permission required),
    /// or nil if MobileWiFi is unavailable or Wi-Fi is not associated.
    func currentSSID() -> String? {
        assert(Thread.isMainThread)
        guard ensureInitialized(), let device else { return nil }
        guard let copyCurrent = sym("WiFiDeviceClientCopyCurrentNetwork",
                                    (@convention(c) (UnsafeRawPointer) -> UnsafeRawPointer?).self),
              let raw = copyCurrent(device) else {
            return nil
        }
        defer { Unmanaged<AnyObject>.fromOpaque(raw).release() }
        let name = ssid(of: raw)
        return name.isEmpty ? nil : name
    }

    func cancel() {
        assert(Thread.isMainThread)
        activeAttemptID &+= 1
        activeTimeoutWork?.cancel()
        activeTimeoutWork = nil
        retryWork?.cancel()
        retryWork = nil
        activeCompletion = nil
        activeLog = nil
        activeScannedRef = nil
        retainedCopy = nil
        if let device {
            sym("WiFiDeviceClientScanCancel", (@convention(c) (UnsafeRawPointer) -> Void).self)?(device)
            sym("WiFiDeviceClientAssociateCancel", (@convention(c) (UnsafeRawPointer) -> Void).self)?(device)
        }
    }

    func join(ssid targetSSID: String,
              password: String,
              log: @escaping (String) -> Void,
              completion: @escaping (JoinOutcome) -> Void) {
        assert(Thread.isMainThread)
        cancel()

        let trimmed = targetSSID.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            completion(.failed("未设置目标 Wi-Fi 名称"))
            return
        }

        guard ensureInitialized(), let manager, let device else {
            completion(.unavailable(setupError ?? "MobileWiFi 不可用"))
            return
        }

        if let active = currentSSID(), active == trimmed {
            log("MobileWiFi 检测到当前已连接 \(trimmed)（\(deviceName)）")
            completion(.associated(alreadyConnected: true))
            return
        }

        activeAttemptID &+= 1
        let attemptID = activeAttemptID
        activeTargetSSID = trimmed
        activePassword = password
        activeLog = log
        activeCompletion = completion
        currentRound = 0
        triedPasswordFallback = false
        activeScannedRef = nil
        retainedCopy = nil

        // Up to 4 cooled-down scan+associate rounds (~16s) to ride through scooter cold-boot AP warmup.
        let timeout = DispatchWorkItem { [weak self] in
            guard let self, self.activeAttemptID == attemptID else { return }
            self.finish(attemptID: attemptID, outcome: .failed("MobileWiFi 扫描/连网超过 20 秒未完成"))
        }
        activeTimeoutWork = timeout
        DispatchQueue.main.asyncAfter(deadline: .now() + 20.0, execute: timeout)

        // Ensure Wi-Fi radio is powered on before scanning.
        if let getPower = sym("WiFiManagerClientGetPower", (@convention(c) (UnsafeMutableRawPointer) -> UInt8).self),
           getPower(manager) == 0 {
            log("MobileWiFi 检测到 Wi-Fi 已关闭，正在自动开启…")
            sym("WiFiManagerClientSetPower", (@convention(c) (UnsafeMutableRawPointer, UInt8) -> Void).self)?(manager, 1)
            scheduleNextRound(attemptID: attemptID, delay: 1.2)
            return
        }

        log("MobileWiFi 已就绪（\(deviceName)），正在免弹窗扫描并直连 \(trimmed)…")
        runRound(attemptID: attemptID, device: device)
    }

    private func scheduleNextRound(attemptID: UInt64, delay: TimeInterval) {
        retryWork?.cancel()
        let work = DispatchWorkItem { [weak self] in
            guard let self, self.activeAttemptID == attemptID, let device = self.device else { return }
            self.runRound(attemptID: attemptID, device: device)
        }
        retryWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func runRound(attemptID: UInt64, device: UnsafeRawPointer) {
        guard activeAttemptID == attemptID else { return }
        if let active = currentSSID(), active == activeTargetSSID {
            activeLog?("MobileWiFi 确认已连上 \(active)（\(deviceName)）")
            finish(attemptID: attemptID, outcome: .associated(alreadyConnected: false))
            return
        }
        currentRound += 1
        activeScannedRef = nil
        startScan(attemptID: attemptID, device: device)
    }

    private func startScan(attemptID: UInt64, device: UnsafeRawPointer) {
        guard activeAttemptID == attemptID else { return }
        guard let scanAsync = sym("WiFiDeviceClientScanAsync",
                                  (@convention(c) (UnsafeRawPointer, CFDictionary, ScanCallback, UnsafeMutableRawPointer?) -> Int32).self) else {
            finish(attemptID: attemptID, outcome: .unavailable("未找到符号 WiFiDeviceClientScanAsync"))
            return
        }

        let callback: ScanCallback = { _, results, error, context in
            let retainedResults: CFArray? = results.map { Unmanaged<CFArray>.fromOpaque($0).takeUnretainedValue() }
            DispatchQueue.main.async {
                guard let context else { return }
                let joiner = Unmanaged<MobileWiFiJoiner>.fromOpaque(context).takeUnretainedValue()
                joiner.handleScanResult(results: retainedResults, error: error)
            }
        }

        let rc = scanAsync(device, [:] as CFDictionary, callback, Unmanaged.passUnretained(self).toOpaque())
        if rc != 0 {
            if currentRound < maxRounds {
                activeLog?("MobileWiFi 第 \(currentRound)/\(maxRounds) 轮扫描启动返回 code=\(rc)，2 秒后重试…")
                scheduleNextRound(attemptID: attemptID, delay: 2.0)
            } else {
                finish(attemptID: attemptID, outcome: .failed("WiFiDeviceClientScanAsync 启动失败（错误码 \(rc)）"))
            }
        }
    }

    private func handleScanResult(results: CFArray?, error: Int32) {
        let attemptID = activeAttemptID
        guard activeCompletion != nil else { return }
        if error != 0 || results == nil {
            if currentRound < maxRounds {
                activeLog?("MobileWiFi 第 \(currentRound)/\(maxRounds) 轮扫描返回错误（code=\(error)），2 秒后重试…")
                scheduleNextRound(attemptID: attemptID, delay: 2.0)
            } else {
                finish(attemptID: attemptID, outcome: .failed("MobileWiFi 扫描返回错误（code=\(error)）"))
            }
            return
        }

        guard let results else { return }
        lastScanResults = results
        let total = CFArrayGetCount(results)
        let target = activeTargetSSID

        var bestMatch: UnsafeRawPointer?
        var bestRSSI = Int.min
        for i in 0..<total {
            guard let ref = CFArrayGetValueAtIndex(results, i) else { continue }
            let name = ssid(of: ref)
            guard name == target else { continue }
            let rssi = (property(ref, "RSSI") as? Int) ?? -100
            if bestMatch == nil || rssi > bestRSSI {
                bestMatch = ref
                bestRSSI = rssi
            }
        }

        guard let scannedRef = bestMatch else {
            if currentRound < maxRounds {
                activeLog?("MobileWiFi 第 \(currentRound)/\(maxRounds) 轮扫描（共 \(total) 个热点）未发现 \(target)，1.5 秒后重试…")
                scheduleNextRound(attemptID: attemptID, delay: 1.5)
                return
            }
            finish(attemptID: attemptID, outcome: .failed("MobileWiFi 连续 \(maxRounds) 轮扫描（最近共 \(total) 个热点）未发现 \(target)，请确认仪表已开机"))
            return
        }

        let isKnown = findKnownNetwork(ssid: target) != nil
        activeScannedRef = scannedRef
        let knownTag = isKnown ? "已保存网络" : "新网络"
        activeLog?("MobileWiFi 第 \(currentRound)/\(maxRounds) 轮扫描命中 \(target)（共 \(total) 个热点，RSSI \(bestRSSI) dBm，\(knownTag)），正在静默关联…")

        if isKnown {
            startAssociate(attemptID: attemptID, networkRef: scannedRef, label: "扫描节点（复用系统密码）")
        } else if !activePassword.isEmpty {
            triedPasswordFallback = true
            associateWithPasswordCopy(attemptID: attemptID, baseRef: scannedRef)
        } else {
            startAssociate(attemptID: attemptID, networkRef: scannedRef, label: "开放/扫描节点")
        }
    }

    private func associateWithPasswordCopy(attemptID: UInt64, baseRef: UnsafeRawPointer) {
        guard let createCopy = sym("WiFiNetworkCreateCopy",
                                   (@convention(c) (CFAllocator?, UnsafeRawPointer) -> UnsafeRawPointer?).self),
              let setPassword = sym("WiFiNetworkSetPassword",
                                    (@convention(c) (UnsafeRawPointer, CFString) -> Void).self),
              let rawCopy = createCopy(kCFAllocatorDefault, baseRef) else {
            finish(attemptID: attemptID, outcome: .failed("无法构造带密码的 WiFiNetwork 副本"))
            return
        }
        let obj = Unmanaged<AnyObject>.fromOpaque(rawCopy).takeRetainedValue()
        retainedCopy = obj
        setPassword(rawCopy, activePassword as CFString)
        startAssociate(attemptID: attemptID, networkRef: rawCopy, label: "预设密码")
    }

    private func startAssociate(attemptID: UInt64, networkRef: UnsafeRawPointer, label: String) {
        guard activeAttemptID == attemptID, let device else { return }
        guard let associateAsync = sym("WiFiDeviceClientAssociateAsync",
                                       (@convention(c) (UnsafeRawPointer, UnsafeRawPointer, AssociateCallback, UnsafeMutableRawPointer?) -> Int32).self) else {
            finish(attemptID: attemptID, outcome: .unavailable("未找到符号 WiFiDeviceClientAssociateAsync"))
            return
        }

        let callback: AssociateCallback = { _, _, _, error, context in
            DispatchQueue.main.async {
                guard let context else { return }
                let joiner = Unmanaged<MobileWiFiJoiner>.fromOpaque(context).takeUnretainedValue()
                joiner.handleAssociateResult(error: error)
            }
        }

        let rc = associateAsync(device, networkRef, callback, Unmanaged.passUnretained(self).toOpaque())
        if rc != 0 {
            if currentRound < maxRounds {
                activeLog?("MobileWiFi 第 \(currentRound)/\(maxRounds) 轮关联启动返回 code=\(rc)（\(label)），2 秒后重新扫网重试…")
                scheduleNextRound(attemptID: attemptID, delay: 2.0)
            } else {
                finish(attemptID: attemptID, outcome: .failed("WiFiDeviceClientAssociateAsync（\(label)）启动失败（code=\(rc)）"))
            }
        }
    }

    private func handleAssociateResult(error: Int32) {
        let attemptID = activeAttemptID
        guard activeCompletion != nil else { return }

        if error == 0 {
            activeLog?("MobileWiFi 关联 \(activeTargetSSID) 成功（error=0）")
            finish(attemptID: attemptID, outcome: .associated(alreadyConnected: false))
            return
        }

        if let active = currentSSID(), active == activeTargetSSID {
            activeLog?("MobileWiFi 回调 code=\(error)，但已确认连上 \(activeTargetSSID)")
            finish(attemptID: attemptID, outcome: .associated(alreadyConnected: false))
            return
        }

        // Cool down 2s before rescanning so scooter AP hostapd & iOS wifid never collide with code=5.
        if currentRound < maxRounds {
            activeLog?("MobileWiFi 第 \(currentRound)/\(maxRounds) 轮关联返回 code=\(error)（车机热点可能刚开机热身中），2 秒后重新扫网重试…")
            scheduleNextRound(attemptID: attemptID, delay: 2.0)
            return
        }

        // Final fallback: if saved profile failed all rounds and user configured an explicit password, try once after cooldown.
        if !triedPasswordFallback, let scannedRef = activeScannedRef, !activePassword.isEmpty {
            triedPasswordFallback = true
            activeLog?("MobileWiFi 第 \(currentRound)/\(maxRounds) 轮返回 code=\(error)，1.5 秒后附带 App 预设密码作最后尝试…")
            retryWork?.cancel()
            let work = DispatchWorkItem { [weak self] in
                guard let self, self.activeAttemptID == attemptID else { return }
                self.associateWithPasswordCopy(attemptID: attemptID, baseRef: scannedRef)
            }
            retryWork = work
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5, execute: work)
            return
        }

        finish(attemptID: attemptID, outcome: .failed("MobileWiFi 连续 \(maxRounds) 轮尝试关联 \(activeTargetSSID) 仍失败（code=\(error)）"))
    }

    private func finish(attemptID: UInt64, outcome: JoinOutcome) {
        guard activeAttemptID == attemptID else { return }
        activeTimeoutWork?.cancel()
        activeTimeoutWork = nil
        retryWork?.cancel()
        retryWork = nil
        let cb = activeCompletion
        activeCompletion = nil
        activeLog = nil
        activeScannedRef = nil
        cb?(outcome)
    }

    private func findKnownNetwork(ssid targetSSID: String) -> UnsafeRawPointer? {
        guard let manager,
              let copyNetworks = sym("WiFiManagerClientCopyNetworks",
                                     (@convention(c) (UnsafeMutableRawPointer) -> UnsafeRawPointer?).self),
              let raw = copyNetworks(manager) else {
            return nil
        }
        let array = Unmanaged<CFArray>.fromOpaque(raw).takeRetainedValue()
        lastKnownNetworks = array
        let count = CFArrayGetCount(array)
        for i in 0..<count {
            guard let ref = CFArrayGetValueAtIndex(array, i) else { continue }
            if ssid(of: ref) == targetSSID {
                return ref
            }
        }
        return nil
    }

    private func ssid(of network: UnsafeRawPointer) -> String {
        guard let raw = sym("WiFiNetworkGetSSID",
                            (@convention(c) (UnsafeRawPointer) -> UnsafeRawPointer?).self)?(network) else {
            return ""
        }
        return Unmanaged<CFString>.fromOpaque(raw).takeUnretainedValue() as String
    }

    private func interfaceName(of device: UnsafeRawPointer) -> String? {
        guard let raw = sym("WiFiDeviceClientGetInterfaceName",
                            (@convention(c) (UnsafeRawPointer) -> UnsafeRawPointer?).self)?(device) else {
            return nil
        }
        return Unmanaged<CFString>.fromOpaque(raw).takeUnretainedValue() as String
    }

    private func property(_ network: UnsafeRawPointer, _ key: String) -> Any? {
        guard let raw = sym("WiFiNetworkGetProperty",
                            (@convention(c) (UnsafeRawPointer, CFString) -> UnsafeRawPointer?).self)?(network, key as CFString) else {
            return nil
        }
        return Unmanaged<AnyObject>.fromOpaque(raw).takeUnretainedValue()
    }

    private func sym<T>(_ name: String, _ type: T.Type) -> T? {
        guard let lib, let pointer = dlsym(lib, name) else { return nil }
        return unsafeBitCast(pointer, to: type)
    }
}
