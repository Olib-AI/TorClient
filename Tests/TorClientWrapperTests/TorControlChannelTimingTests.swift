import Darwin
import Foundation
import Testing
@testable import TorClientWrapper

/// A local scripted peer. No Tor daemon, internet access or real credentials.
/// Peer operations are nonblocking so an unexpected transport failure cannot
/// leave the test waiting for the next command.
@Suite("Control channel timing")
struct TorControlChannelTimingTests {
    private enum FixtureError: Error { case socketPair, sendFailed }

    private func withChannel(
        _ body: (TorControlChannel, Int32) async throws -> Void
    ) async throws {
        var pair = [Int32](repeating: -1, count: 2)
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw FixtureError.socketPair }
        let channel = TorControlChannel()
        channel.attach(pair[0])
        defer { _ = Darwin.close(pair[1]) }
        do {
            try await body(channel, pair[1])
        } catch {
            await channel.close()
            throw error
        }
        await channel.close()
    }

    private func sendFixture(_ text: String, to peer: Int32) throws {
        let bytes = Array(text.utf8)
        let sent = bytes.withUnsafeBytes { buffer in
            Darwin.send(peer, buffer.baseAddress!, buffer.count, Int32(MSG_DONTWAIT))
        }
        guard sent == bytes.count else { throw FixtureError.sendFailed }
    }

    private func expectTimeout(_ channel: TorControlChannel, _ command: TorControlCommand) async throws {
        do {
            _ = try await channel.execute(command, timeout: .milliseconds(80))
            Issue.record("An incomplete or absent reply must time out")
        } catch let error as TorControlError {
            #expect(error == .timedOut(command: command.verb))
        }
    }

    @Test func silentPeerThenLateReplyAndEvent() async throws {
        try await withChannel { channel, peer in
            let command = try TorControlCommand.getInfo(["version"])
            try await expectTimeout(channel, command)
            // Send the old reply only after its deadline. An asynchronous event
            // must not consume the late-reply allowance.
            try sendFixture("650 notice\r\n250 stale\r\n250 current\r\n", to: peer)
            let reply = try await channel.execute(command, timeout: .seconds(2))
            #expect(reply.message == "current")
        }
    }

    @Test func partialReplySurvivesTimeoutWithoutCrossingCommands() async throws {
        try await withChannel { channel, peer in
            let command = try TorControlCommand.getInfo(["version"])
            try sendFixture("250 old\r", to: peer)
            try await expectTimeout(channel, command)
            try sendFixture("\n250 fresh\r\n", to: peer)
            let reply = try await channel.execute(command, timeout: .seconds(2))
            #expect(reply.message == "fresh")
        }
    }

    @Test func successiveTimeoutsDiscardExactlyTwoLateReplies() async throws {
        try await withChannel { channel, peer in
            let command = try TorControlCommand.getInfo(["version"])
            try await expectTimeout(channel, command)
            try await expectTimeout(channel, command)
            try sendFixture("250 old1\r\n551 old2\r\n250 fresh\r\n", to: peer)
            let reply = try await channel.execute(command, timeout: .seconds(2))
            #expect(reply.message == "fresh")
        }
    }

    @Test func closedPeerIsDistinctFromTimeout() async throws {
        try await withChannel { channel, peer in
            let command = try TorControlCommand.getInfo(["version"])
            try #require(Darwin.shutdown(peer, Int32(SHUT_WR)) == 0)
            do {
                _ = try await channel.execute(command, timeout: .seconds(2))
                Issue.record("Expected end of stream")
            } catch let error as TorControlError {
                #expect(error == .socketClosed)
            }
        }
    }
}
