import AVFoundation
import Foundation
import UIKit
import VaultKit

// M-iPhone "Scan QR" (PLAN §4 OTP: "QR scan on mobile"): the decisions behind the scanner, kept apart
// from AVFoundation so the simulator (no camera) can test them.
//
// A scanned string is a SECRET: an `otpauth://` URI carries the TOTP seed. It is never logged, never
// put in a notification, the pasteboard or an image, and never kept here: it goes straight into the
// editor's one-time-code field (a SecureField), which saves only with the editor's own Save. Error
// text never echoes it.

/// Why a scanned QR code can't fill the one-time-code field. The messages name the kind of code,
/// never its content.
enum OtpScanProblem: Equatable {
    /// Not an `otpauth://` URI at all (a web link, plain text, a Wi-Fi code…).
    case notOtp
    /// An authenticator app's export (`otpauth-migration://`, several accounts in one code).
    case migrationExport
    /// Steam Guard (`encoder=steam`): the core doesn't do Steam's alphabet.
    case steam
    /// An `otpauth://` URI the core can't use (no secret, bad encoding, unknown type or algorithm…).
    case unreadable

    var message: String {
        switch self {
        case .notOtp:
            return "That QR code isn't a one-time-code setup code. Scan the code the site shows when you turn on two-factor authentication."
        case .migrationExport:
            return "That's an export from an authenticator app, which Password Vault can't read. Scan each site's own setup code instead."
        case .steam:
            return "Steam Guard codes aren't supported."
        case .unreadable:
            return "That one-time-code QR code is damaged or uses settings Password Vault can't read."
        }
    }
}

enum OtpScanDecision: Equatable {
    /// Fill the editor's one-time-code field with the scanned string.
    case accept
    case reject(OtpScanProblem)
}

/// Decides what a scanned string is. The app's checker asks the core; tests swap in a stub.
protocol OtpUriChecking {
    func decide(_ scanned: String) -> OtpScanDecision
}

/// The core decides (all OTP logic stays in `pvault-core`): the scanner accepts exactly what the
/// editor's save accepts for its `otp` field (`parse_otpauth_uri`: `otpauth://totp/…` and
/// `otpauth://hotp/…`), since it is only a faster way to type that field.
struct CoreOtpUriChecker: OtpUriChecking {
    func decide(_ scanned: String) -> OtpScanDecision {
        do {
            // The code itself isn't used (time 0): this only runs the core's parser.
            _ = try totpFromUri(uri: scanned, unixTimeS: 0)
            return .accept
        } catch let PvaultError.InvalidInput(code, _) {
            return Self.decision(forCode: code, scheme: Self.scheme(of: scanned))
        } catch {
            return .reject(.unreadable)
        }
    }

    /// `totpFromUri`'s refusal codes: the parser's (`crates/pvault-core/src/otp/uri.rs`) and
    /// `unsupported`, which it returns only after a successful parse of an HOTP URI (it can't show
    /// a counter code; the editor's save stores it all the same, so the scanner fills it).
    static func decision(forCode code: String, scheme: String) -> OtpScanDecision {
        switch code {
        case "unsupported": return .accept
        case "unsupported_encoder": return .reject(.steam)
        default:
            switch scheme {
            case "otpauth": return .reject(.unreadable)
            case "otpauth-migration": return .reject(.migrationExport)
            default: return .reject(.notOtp)
            }
        }
    }

    /// The URI scheme, lower-cased, for choosing the message only ("" when there is none). Reads at
    /// most the first 32 characters and never the rest.
    static func scheme(of s: String) -> String {
        let head = s.prefix(32)
        guard let colon = head.firstIndex(of: ":") else { return "" }
        let scheme = head[..<colon]
        guard !scheme.isEmpty, scheme.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "+-.".contains($0)) }) else {
            return ""
        }
        return scheme.lowercased()
    }
}

/// The camera permission as the scanner needs it.
enum CameraAccess: Equatable {
    case notDetermined, authorized, denied, restricted
    /// No camera at all (the simulator, or one in use by nothing we can open).
    case noCamera
}

/// The camera permission, behind a protocol so the tests pick each state.
protocol CameraAccessing {
    var status: CameraAccess { get }
    /// Shows the system's permission prompt (only when `status` is `.notDetermined`).
    func request() async -> Bool
}

struct SystemCamera: CameraAccessing {
    var status: CameraAccess {
        guard AVCaptureDevice.default(for: .video) != nil else { return .noCamera }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return .authorized
        case .notDetermined: return .notDetermined
        case .restricted: return .restricted
        case .denied: return .denied
        @unknown default: return .denied
        }
    }

    func request() async -> Bool {
        await AVCaptureDevice.requestAccess(for: .video)
    }
}

/// The scanner's state: which screen to show, the last problem, and whether a code was taken.
@MainActor
final class QRScanModel: ObservableObject {
    enum Screen: Equatable {
        /// Before the permission is known (and while iOS's prompt is up).
        case starting
        case scanning
        case denied
        case restricted
        case noCamera
        /// Allowed, but the capture session couldn't be set up (camera busy, multitasking).
        case unavailable
    }

    @Published private(set) var screen: Screen = .starting
    @Published private(set) var problem: OtpScanProblem?
    /// One valid code was handed to the editor: the session stops and the screen closes.
    @Published private(set) var finished = false

    private let camera: CameraAccessing
    private let checker: OtpUriChecking
    private let onCode: (String) -> Void

    init(camera: CameraAccessing, checker: OtpUriChecking, onCode: @escaping (String) -> Void) {
        self.camera = camera
        self.checker = checker
        self.onCode = onCode
    }

    /// Runs when the scanner opens: the only place the permission is asked.
    func open() async {
        switch camera.status {
        case .authorized: screen = .scanning
        case .notDetermined: screen = await camera.request() ? .scanning : .denied
        case .denied: screen = .denied
        case .restricted: screen = .restricted
        case .noCamera: screen = .noCamera
        }
    }

    /// The capture session couldn't start.
    func cameraFailed() {
        if screen == .scanning, !finished { screen = .unavailable }
    }

    /// One decoded QR string. `true` = taken (the caller stops the camera at once); a rejected one
    /// leaves the camera running and shows why, without the content.
    @discardableResult
    func handle(_ scanned: String) -> Bool {
        guard !finished, screen == .scanning else { return false }
        switch checker.decide(scanned) {
        case .accept:
            finished = true
            problem = nil
            onCode(scanned)
            return true
        case let .reject(p):
            if problem != p { problem = p }
            return false
        }
    }
}

/// The capture session: back camera → `AVCaptureMetadataOutput` with `.qr` only. No video data
/// output, no photo output, nothing recorded: AVFoundation hands over decoded strings only, and the
/// session is stopped and emptied as soon as one is taken or the screen closes.
final class QRCapture: NSObject, ObservableObject, AVCaptureMetadataOutputObjectsDelegate {
    let session = AVCaptureSession()
    private let queue = DispatchQueue(label: AppConfig.appId + ".qr-capture")
    private var configured = false
    /// Set by `tearDown` (on the queue): this capture never starts again.
    private var tornDown = false
    /// Main thread only. Returns `true` when the string was taken.
    var onString: ((String) -> Bool)?
    /// Main thread only: the session couldn't be set up.
    var onFailure: (() -> Void)?

    /// Adds the camera input and the QR output (once), then starts.
    func start() {
        queue.async { [self] in
            guard !tornDown else { return }
            if !configured {
                configured = configure()
                if !configured {
                    DispatchQueue.main.async { [weak self] in self?.onFailure?() }
                    return
                }
            }
            if !session.isRunning { session.startRunning() }
        }
    }

    func stop() {
        queue.async { [self] in
            if session.isRunning { session.stopRunning() }
        }
    }

    /// Stops and removes every input and output, so nothing more is delivered.
    func tearDown() {
        onString = nil
        onFailure = nil
        queue.async { [self] in
            tornDown = true
            if session.isRunning { session.stopRunning() }
            session.beginConfiguration()
            for o in session.outputs {
                (o as? AVCaptureMetadataOutput)?.setMetadataObjectsDelegate(nil, queue: nil)
                session.removeOutput(o)
            }
            for i in session.inputs { session.removeInput(i) }
            session.commitConfiguration()
            configured = false
        }
    }

    /// All or nothing: a step that fails leaves the session empty, so a later try starts clean.
    private func configure() -> Bool {
        guard let device = AVCaptureDevice.default(.builtInWideAngleCamera, for: .video, position: .back)
            ?? AVCaptureDevice.default(for: .video),
            let input = try? AVCaptureDeviceInput(device: device) else { return false }
        session.beginConfiguration()
        defer { session.commitConfiguration() }
        guard session.canAddInput(input) else { return false }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else {
            session.removeInput(input)
            return false
        }
        session.addOutput(output)
        guard output.availableMetadataObjectTypes.contains(.qr) else {
            session.removeOutput(output)
            session.removeInput(input)
            return false
        }
        output.metadataObjectTypes = [.qr]
        output.setMetadataObjectsDelegate(self, queue: .main)
        return true
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject],
                        from connection: AVCaptureConnection)
    {
        // Delivered on the main queue (setMetadataObjectsDelegate above).
        for case let code as AVMetadataMachineReadableCodeObject in objects where code.type == .qr {
            guard let s = code.stringValue, let take = onString else { continue }
            if take(s) {
                tearDown()
                return
            }
        }
    }
}
