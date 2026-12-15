import AVFoundation
import SwiftUI
import VaultKit

/// M-iPhone "Scan QR": reads a one-time-code setup QR into the editor's one-time-code field
/// (`OtpScan.swift` has the rules). Opened only from the item editor; the AutoFill extension has
/// no camera path.
struct QRScanView: View {
    @EnvironmentObject var session: VaultSession
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var model: QRScanModel
    @StateObject private var capture = QRCapture()
    /// "Type the otpauth:// link instead": the editor closes this and focuses its field.
    let onTypeInstead: () -> Void

    init(onCode: @escaping (String) -> Void, onTypeInstead: @escaping () -> Void,
         camera: CameraAccessing = SystemCamera(), checker: OtpUriChecking = CoreOtpUriChecker())
    {
        _model = StateObject(wrappedValue: QRScanModel(camera: camera, checker: checker, onCode: onCode))
        self.onTypeInstead = onTypeInstead
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                switch model.screen {
                case .starting, .scanning: viewfinder
                case .denied: blocked(
                        title: "Camera access is off",
                        text: "To scan, allow the camera for Password Vault in Settings → Privacy & Security → Camera.",
                        settings: true)
                case .restricted: blocked(
                        title: "The camera is restricted",
                        text: "This iPhone's restrictions (Screen Time or a device profile) don't allow the camera here.",
                        settings: false)
                case .noCamera: blocked(
                        title: "No camera",
                        text: "This device has no camera to scan with.",
                        settings: false)
                case .unavailable: blocked(
                        title: "The camera didn't start",
                        text: "Another app may be using it. Close this and try again.",
                        settings: false)
                }
                Button("Type the otpauth:// link instead") { onTypeInstead() }
                    .pvButton(.link, fullWidth: false)
                    .font(PVType.sans(15, relativeTo: .subheadline))
            }
            .padding(.horizontal, 16).padding(.top, 8).padding(.bottom, 50)
            .frame(maxWidth: 560)
            .frame(maxWidth: .infinity)
        }
        .background(PV.bg)
        .navigationTitle("Scan QR")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } } }
        .task {
            let m = model
            // Called on the main queue (QRCapture's delegate queue).
            capture.onString = { [weak m] s in MainActor.assumeIsolated { m?.handle(s) ?? false } }
            capture.onFailure = { [weak m] in MainActor.assumeIsolated { m?.cameraFailed() } }
            await model.open()
            // Closed while iOS's permission prompt was up: never start a camera for a gone screen.
            guard !Task.isCancelled else { return }
            run()
        }
        .onChange(of: scenePhase) { _, _ in run() }
        .onChange(of: model.screen) { _, _ in run() }
        .onChange(of: model.finished) { _, done in
            if done {
                capture.tearDown()
                dismiss()
            }
        }
        .onChange(of: model.problem) { _, p in
            if let p { UIAccessibility.post(notification: .announcement, argument: p.message) }
        }
        .onChange(of: session.lockGeneration) { _, _ in dismiss() }
        .onDisappear { capture.tearDown() }
    }

    /// The camera runs only while this screen is in front and still scanning: backgrounding or
    /// the app switcher stops it (and hides the preview, below).
    func run() {
        if model.screen == .scanning, !model.finished, scenePhase == .active {
            capture.start()
        } else {
            capture.stop()
        }
    }

    var viewfinder: some View {
        VStack(alignment: .leading, spacing: 18) {
            ZStack {
                RoundedRectangle(cornerRadius: PV.radiusCard).fill(PV.sunken)
                // D22: no camera image outside the active app (the app switcher's snapshot gets
                // the plain field, whether or not the privacy cover reaches this sheet).
                if model.screen == .scanning, scenePhase == .active {
                    CameraPreview(session: capture.session)
                        .clipShape(RoundedRectangle(cornerRadius: PV.radiusCard))
                }
                PVPathShape(Self.brackets, grid: 220)
                    .stroke(PV.text, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                    .frame(width: 220, height: 220)
                    .accessibilityHidden(true)
            }
            .frame(height: 420)
            .overlay(RoundedRectangle(cornerRadius: PV.radiusCard).stroke(PV.borderStrong, lineWidth: 1))
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Camera view")
            .accessibilityHint("Point the camera at the one-time-code QR code.")
            Text("Point at the QR code the site shows when you turn on two-factor authentication.")
                .font(PVType.sans(15, relativeTo: .subheadline)).foregroundStyle(PV.textMuted)
                .fixedSize(horizontal: false, vertical: true)
            if let p = model.problem {
                PVBanner(.danger) {
                    Text(p.message).font(PVType.sans(15, relativeTo: .subheadline))
                        .fixedSize(horizontal: false, vertical: true)
                }
                .accessibilityElement(children: .combine)
            }
        }
    }

    func blocked(title: String, text: String, settings: Bool) -> some View {
        PVCard {
            VStack(alignment: .leading, spacing: 12) {
                Text(title).font(PVType.sans(17, .bold, relativeTo: .headline))
                Text(text).font(PVType.sans(15, relativeTo: .subheadline)).foregroundStyle(PV.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
                if settings, let url = URL(string: UIApplication.openSettingsURLString) {
                    Button("Open Settings") { UIApplication.shared.open(url) }.pvButton(.secondary)
                }
            }
            .padding(14)
        }
    }

    /// The board's four viewfinder corners (220-unit grid).
    static let brackets = "M2 40V12A10 10 0 0 1 12 2h28M180 2h28a10 10 0 0 1 10 10v28M218 180v28a10 10 0 0 1-10 10h-28M40 218H12A10 10 0 0 1 2 208v-28"
}

/// The live camera image (an `AVCaptureVideoPreviewLayer`: shown, never captured or saved).
struct CameraPreview: UIViewRepresentable {
    let session: AVCaptureSession

    final class PreviewView: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
        var preview: AVCaptureVideoPreviewLayer { layer as! AVCaptureVideoPreviewLayer }
    }

    func makeUIView(context: Context) -> PreviewView {
        let v = PreviewView()
        v.preview.session = session
        v.preview.videoGravity = .resizeAspectFill
        v.isAccessibilityElement = false
        return v
    }

    func updateUIView(_ uiView: PreviewView, context: Context) {}

    static func dismantleUIView(_ uiView: PreviewView, coordinator: ()) {
        uiView.preview.session = nil
    }
}
