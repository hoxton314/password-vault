// End-to-end against a throwaway local pvault-server (never the live one), compiled only into a
// simulator test build with the `dev-server` bindings: run `scripts/dev-e2e.sh` from the server. It
// starts the server there, forwards its unix socket to the Mac, builds the core with
// `--dev-server` and runs these tests with PVAULT_DEV_SOCKET set.
//
// What can't be driven here: sign-up and enrolment need attested YubiKey registrations/assertions
// (allowlisted AAGUID + attestation CA); the synthetic authenticator lives in the Rust test support
// (crates/pvault-ffi/tests/support), which `cargo test -p pvault-ffi` runs end to end.
#if PVAULT_DEV_SERVER
    import XCTest
    @testable import VaultKit

    final class DevServerTests: XCTestCase {
        var keys: PlatformKeys!

        override func setUpWithError() throws {
            guard let s = ProcessInfo.processInfo.environment["PVAULT_DEV_SOCKET"], !s.isEmpty else {
                throw XCTSkip("no PVAULT_DEV_SOCKET (run scripts/dev-e2e.sh)")
            }
            keys = PlatformKeys(backing: .softwareDebugSimulator, accessGroup: nil, namespace: "pvault.e2e.\(UUID().uuidString)")
        }

        override func tearDown() { keys?.deleteAll() }

        func setup() throws -> SetupSession {
            let key = try EnclaveDeviceKey.makeNew(keys: keys, context: UnlockContext())
            return try SetupSession(endpoint: VaultSession.defaultEndpoint(), info: ClientInfo(platform: .ios, appVersion: "0.7.0"),
                                    deviceName: "iOS simulator e2e", key: key, deviceId: nil)
        }

        func testMetaOverTheDevTransport() async throws {
            let ep = try VaultSession.defaultEndpoint()
            XCTAssertFalse(ep.isProduction(), "PVAULT_DEV_SOCKET must select the dev transport")
            let meta = try await setup().meta()
            XCTAssertEqual(meta.rpId, AppConfig.serverHost)
        }

        func testWrongSetupTokenIsRefused() async throws {
            do {
                _ = try await setup().signupBegin(setupToken: "not-a-token", username: "owner")
                XCTFail("accepted")
            } catch let PvaultError.Server(code, status, _, _, _) {
                XCTAssertEqual(code, "setup_token_invalid")
                XCTAssertEqual(status, 403)
            }
        }

        /// An enrolment for an account that doesn't exist: pre-login (the server answers with
        /// decoy KDF parameters at the real cost), **Argon2id in this process**, refused AuthKey.
        /// The memory numbers are the simulator measurement of PLAN §4 (app process; the
        /// extension's jetsam limit isn't enforced in the simulator, see README "g").
        func testArgon2MemoryInProcess() async throws {
            let s = try setup()
            var code = ""
            let report = await MemoryReport.measure {
                do {
                    _ = try await s.enrolBegin(username: "nobody-\(UUID().uuidString.prefix(8))",
                                               masterPassword: "plaza unbounded oxidize rumble tadpole smirk overdue")
                } catch let PvaultError.WrongCredentials(c, _) {
                    code = c
                } catch {
                    code = VaultSession.code(error)
                }
            }
            XCTAssertEqual(code, "wrong_master_password")
            print("ARGON2-MEASURE \(report.description.replacingOccurrences(of: "\n", with: " | "))")
            // Argon2id at m = 64 MiB really ran here: the footprint grew by most of it.
            XCTAssertGreaterThanOrEqual(report.peakFootprint, report.before.footprint + (48 << 20))
        }
    }
#endif
