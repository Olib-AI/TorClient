import Foundation
import Testing
@testable import TorClientWrapper

/// The command line Tor starts with: every SOCKS listener asks for extended
/// (prop304) onion-service error codes without changing stream isolation.
@Suite("Tor arguments")
struct TorArgumentsTests {
    private static let dataDirectory = URL(fileURLWithPath: "/tmp/tor-arguments-test")

    /// The value that follows `--SocksPort`.
    private static func socksPortValue(_ mode: TorConfiguration.PortMode) throws -> String {
        let arguments = TorService.arguments(for: TorConfiguration(dataDirectory: dataDirectory, socksPort: mode))
        let flag = try #require(arguments.firstIndex(of: "--SocksPort"))
        #expect(arguments.filter { $0 == "--SocksPort" }.count == 1)
        return try #require(arguments.indices.contains(flag + 1) ? arguments[flag + 1] : nil)
    }

    @Test("Every port mode carries ExtendedErrors in one argv element", arguments: [
        (TorConfiguration.PortMode.auto, "auto ExtendedErrors"),
        (.fixed(9050), "9050 ExtendedErrors"),
        (.unix(path: "/private/var/mobile/tor/socks.sock"), "unix:/private/var/mobile/tor/socks.sock ExtendedErrors"),
    ])
    func socksPortCarriesExtendedErrors(mode: TorConfiguration.PortMode, expected: String) throws {
        #expect(try Self.socksPortValue(mode) == expected)
    }

    @Test("The address part is unchanged and comes first")
    func addressComesFirst() throws {
        for mode: TorConfiguration.PortMode in [.auto, .fixed(1), .fixed(65535), .unix(path: "/a/b.sock")] {
            let value = try Self.socksPortValue(mode)
            let tokens = value.split(separator: " ", omittingEmptySubsequences: false).map(String.init)
            #expect(tokens.first == mode.torArgument)
            #expect(Array(tokens.dropFirst()) == TorConfiguration.socksPortFlags)
        }
    }

    @Test("Only ExtendedErrors is added: no isolation or listener-behaviour flags")
    func onlyExtendedErrors() throws {
        #expect(TorConfiguration.socksPortFlags == ["ExtendedErrors"])
        let value = try Self.socksPortValue(.auto)
        for flag in ["Isolate", "NoIsolate", "SessionGroup", "KeepAlive", "PreferSOCKSNoAuth",
                     "OnionTraffic", "DNSRequest", "IPv4Traffic", "IPv6Traffic", "Writable", "Cache"] {
            #expect(!value.contains(flag), "unexpected SocksPort flag \(flag)")
        }
    }

    @Test("A usable Unix socket path survives the split into address and flags")
    func unixPathRoundTrips() throws {
        let path = "/private/var/mobile/Containers/Data/tor/socks.sock"
        #expect(TorConfiguration.isUsableUnixSocketPath(path))
        let value = try Self.socksPortValue(.unix(path: path))
        // Tor reads the address up to the first whitespace (config.c,
        // port_cfg_line_extract_addrport); a usable path has none.
        let address = try #require(value.split(separator: " ").first.map(String.init))
        #expect(TorSocksListener(listenerAddress: address) == .unix(path: path))
        #expect(!TorConfiguration.isUsableUnixSocketPath(path + " ExtendedErrors"))
    }

    @Test("Listener readback still parses: GETINFO and the startup log carry no flags")
    func listenerReadbackIgnoresFlags() throws {
        let entries = try #require(TorControlValue.socksListenerEntries(#""127.0.0.1:41234" "unix:/a/socks.sock""#))
        #expect(entries == [.tcp(host: "127.0.0.1", port: 41234), .unix(path: "/a/socks.sock")])
        #expect(TorService.socksListener(fromLogLine: "[notice] Opened Socks listener connection (ready) on 127.0.0.1:41234")
            == .tcp(host: "127.0.0.1", port: 41234))
        #expect(TorService.socksListener(fromLogLine: "[notice] Opened Socks listener connection (ready) on /a/socks.sock")
            == .unix(path: "/a/socks.sock"))
    }

    @Test("The other options are still present")
    func otherOptionsUnchanged() {
        let arguments = TorService.arguments(for: TorConfiguration(dataDirectory: Self.dataDirectory))
        #expect(arguments.first == "tor")
        for option in ["--DataDirectory", "--ControlPort", "--ClientOnly", "--DirCache"] {
            #expect(arguments.contains(option))
        }
        #expect(!arguments.contains("ExtendedErrors"), "flags belong inside the SocksPort value, not as their own argument")
    }
}
