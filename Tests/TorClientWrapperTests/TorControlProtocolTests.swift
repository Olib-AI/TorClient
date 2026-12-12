import Testing
import TorClientWrapper

@Suite("Control protocol")
struct TorControlProtocolTests {
    @Test func parsesFirstReplyFromNonzeroSlice() {
        let first = Array("250 OK\r\n".utf8)
        let bytes = Array("prefix".utf8) + first + Array("650 notice\n".utf8)
        let reply = TorControlReply(
            statusCode: 250,
            lines: [.init(statusCode: 250, kind: .end, text: "OK")]
        )
        #expect(TorControlReplyParser.parse(bytes.dropFirst(6)) == .reply(reply, consumedBytes: first.count))
    }

    @Test func parsesMultilineReplyAndUnstuffsData() throws {
        let text = "250-item=value=tail\r\n250-default\r\n250+document=\r\nfirst\r\n..second\r\n.\r\n250 OK\r\n"
        var reader = TorControlReplyReader()
        reader.append(text.utf8)
        let reply = try #require(try reader.nextReply())

        #expect(reply.isSuccess)
        #expect(reply.lines.map(\.kind) == [.mid, .mid, .data, .end])
        let dataLine = try #require(reply.lines.first { $0.kind == .data })
        #expect(dataLine.data == ["first", ".second"])
        #expect(reply.keyValues == ["item": "value=tail", "default": "", "document": "first\n.second"])
        #expect(reply.message == "OK")
        #expect(reader.bufferedByteCount == 0)
    }

    @Test func buffersPartialReplyAndPreservesTrailingReply() throws {
        var reader = TorControlReplyReader()
        let prefix = "250-item=value\r\n250 OK\r"
        reader.append(prefix.utf8)
        #expect(try reader.nextReply() == nil)
        #expect(reader.bufferedByteCount == prefix.utf8.count)

        let event = "650 notice\n"
        reader.append(("\n" + event).utf8)
        let reply = try #require(try reader.nextReply())
        #expect(reply.keyValues == ["item": "value"])
        #expect(reader.bufferedByteCount == event.utf8.count)

        let next = try #require(try reader.nextReply())
        #expect(next.isAsynchronousEvent)
        #expect(!next.isSuccess)
        #expect(next.message == "notice")
        #expect(try reader.nextReply() == nil)
    }

    @Test(arguments: ["25", "ABC text", "700 text", "250?text"])
    func rejectsMalformedStatusLines(line: String) {
        let bytes = Array((line + "\n").utf8)
        #expect(TorControlReplyParser.parse(bytes[...]) == .failure(.malformedLine(line)))
    }

    @Test func reportsInvalidEncodingAndMixedStatusCodes() {
        let invalidUTF8 = Array("250 ".utf8) + [0xFF, 0x0A]
        #expect(TorControlReplyParser.parse(invalidUTF8[...]) == .failure(.invalidEncoding))

        let mixedStatus = Array("250-item=value\n251 OK\n".utf8)
        #expect(
            TorControlReplyParser.parse(mixedStatus[...]) ==
            .failure(.inconsistentStatusCodes(expected: 250, found: 251))
        )
    }

    @Test func enforcesLineAndReplyByteLimits() {
        let limits = TorControlReplyParser.Limits(maxLineBytes: 6, maxReplyBytes: 8)
        let complete = Array("250 OK\r\n".utf8)
        let reply = TorControlReply(
            statusCode: 250,
            lines: [.init(statusCode: 250, kind: .end, text: "OK")]
        )
        #expect(TorControlReplyParser.parse(complete[...], limits: limits) == .reply(reply, consumedBytes: 8))

        for text in ["250 ABC", "250 ABC\n"] {
            let bytes = Array(text.utf8)
            #expect(TorControlReplyParser.parse(bytes[...], limits: limits) == .failure(.lineTooLong(limit: 6)))
        }

        for text in ["250-a\n250", "250-a\n250 OK\n"] {
            let bytes = Array(text.utf8)
            #expect(TorControlReplyParser.parse(bytes[...], limits: limits) == .failure(.replyTooLarge(limit: 8)))
        }
    }

    @Test func acceptsBoundaryLengthLineSplitBetweenCRAndLF() throws {
        let limits = TorControlReplyParser.Limits(maxLineBytes: 6, maxReplyBytes: 8)
        let prefix = Array("250 OK\r".utf8)
        #expect(TorControlReplyParser.parse(prefix[...], limits: limits) == .incomplete)

        var reader = TorControlReplyReader(limits: limits)
        reader.append(prefix)
        #expect(try reader.nextReply() == nil)
        reader.append([0x0A])
        let reply = try #require(try reader.nextReply())
        #expect(reply.message == "OK")

        // One byte over the limit still fails before the LF arrives.
        let over = Array("250 OKK\r".utf8)
        #expect(TorControlReplyParser.parse(over[...], limits: limits) == .failure(.lineTooLong(limit: 6)))
    }

    @Test func readerKeepsReportingOriginalFailure() {
        var reader = TorControlReplyReader()
        reader.append("oops\n".utf8)
        #expect(throws: TorControlProtocolError.malformedLine("oops")) {
            try reader.nextReply()
        }
        #expect(reader.bufferedByteCount == 0)

        reader.append("250 OK\n".utf8)
        #expect(throws: TorControlProtocolError.malformedLine("oops")) {
            try reader.nextReply()
        }
    }

    @Test func rejectsEmptyCommandArguments() {
        #expect(throws: TorControlCommandError.emptyKeyList) { try TorControlCommand.getInfo([]) }
        #expect(throws: TorControlCommandError.emptyKeyList) { try TorControlCommand.getConf([]) }
        #expect(throws: TorControlCommandError.emptyKeyList) { try TorControlCommand.setConf([]) }
    }

    @Test func validatesKeywordsAndValues() {
        #expect(throws: TorControlCommandError.invalidKeyword("two words")) {
            try TorControlCommand.getInfo(["two words"])
        }
        #expect(throws: TorControlCommandError.invalidKeyword(String(repeating: "a", count: 64))) {
            try TorControlCommand.getConf([String(repeating: "a", count: 257)])
        }
        #expect(throws: TorControlCommandError.invalidValue(key: "Example")) {
            try TorControlCommand.setConf([.init("Example", "one\u{0000}two")])
        }
    }

    @Test func quotesValuesAndEncodesResetSettings() throws {
        let command = try TorControlCommand.setConf([.init("Example", #"a"b\c"#), .init("Reset", nil)])
        #expect(command.line == #"SETCONF Example="a\"b\\c" Reset"#)
        #expect(command.wireBytes == Array(command.line.utf8) + [0x0D, 0x0A])
    }

    @Test func commandByteLimitIncludesTerminator() throws {
        let limit = TorControlCommand.maxLineBytes
        let overhead = "SETCONF Example=\"\"\r\n".utf8.count
        let value = String(repeating: "a", count: limit - overhead)
        let command = try TorControlCommand.setConf([.init("Example", value)])
        #expect(command.wireBytes.count == limit)
        #expect(throws: TorControlCommandError.commandTooLong(limit: limit)) {
            try TorControlCommand.setConf([.init("Example", value + "a")])
        }
    }
}
