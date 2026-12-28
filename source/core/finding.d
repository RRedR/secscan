module core.finding;

import std.algorithm : canFind;
import std.array : appender, replace;
import std.ascii : isHexDigit;
import std.conv : to;
import std.digest.sha : sha256Of, toHexString;
import std.format : format;
import std.path : asNormalizedPath;
import std.utf : byDchar, byUTF;

enum Severity : ubyte
{
    low = 1,
    medium = 2,
    high = 3,
    critical = 4
}

string redactSecret(string secret) @safe pure nothrow
out (result)
{
    assert(result.length > 0, "Redacted secret must not be empty");
    assert(result != secret, "redactSecret must never return the raw secret");
}
do
{
    dchar[] chars;
    foreach (dchar c; secret.byDchar)
    {
        chars ~= c;
    }

    if (chars.length <= 8)
    {
        return secret == "****" ? "<redacted>" : "****";
    }

    auto buf = appender!string();
    foreach (char c; chars[0 .. 4].byUTF!char)
    {
        buf.put(c);
    }
    buf.put("...");
    foreach (char c; chars[$ - 2 .. $].byUTF!char)
    {
        buf.put(c);
    }

    string redacted = buf.data;
    if (redacted == secret)
    {
        return "****";
    }
    return redacted;
}

private string normalizePathForFingerprint(string filePath) @safe pure
in (filePath.length > 0, "filePath must not be empty")
out (result)
{
    assert(result.length > 0, "Normalized path must not be empty");
    assert(!result.canFind('\\'), "Normalized path must not contain backslashes");
}
do
{
    string forwardSlashed = filePath.replace("\\", "/");
    string normalized = forwardSlashed.asNormalizedPath.to!string.replace("\\", "/");
    return normalized.length > 0 ? normalized : forwardSlashed;
}

string computeFingerprint(string filePath, size_t lineNumber, string ruleId, string rawMatch) @safe pure
in (filePath.length > 0, "filePath must not be empty")
in (lineNumber > 0, "lineNumber must be >= 1")
in (ruleId.length > 0, "ruleId must not be empty")
in (rawMatch.length > 0, "rawMatch must not be empty")
out (result)
{
    assert(result.length == 64, "SHA-256 hex fingerprint must be 64 characters");
    foreach (ch; result)
    {
        assert(isHexDigit(ch), "Fingerprint must contain only hexadecimal digits");
    }
}
do
{
    const string normalizedPath = normalizePathForFingerprint(filePath);
    auto payload = format("%s:%d:%s:%s", normalizedPath, lineNumber, ruleId, rawMatch);
    auto digest = sha256Of(cast(const(ubyte)[]) payload);
    return digest.toHexString().idup;
}

struct Finding
{
    string ruleId;
    string title;
    Severity severity;
    string filePath;
    size_t lineNumber;
    string redactedMatch;
    string fingerprint;

    this(
        string ruleId,
        string title,
        Severity severity,
        string filePath,
        size_t lineNumber,
        string redactedMatch,
        string fingerprint
    ) @safe pure nothrow @nogc
    {
        this.ruleId = ruleId;
        this.title = title;
        this.severity = severity;
        this.filePath = filePath;
        this.lineNumber = lineNumber;
        this.redactedMatch = redactedMatch;
        this.fingerprint = fingerprint;
    }

    invariant
    {
        assert(ruleId.length > 0, "Finding.ruleId must not be empty");
        assert(title.length > 0, "Finding.title must not be empty");
        assert(severity >= Severity.low && severity <= Severity.critical, "Finding.severity out of range");
        assert(filePath.length > 0, "Finding.filePath must not be empty");
        assert(lineNumber > 0, "Finding.lineNumber must be >= 1");
        assert(redactedMatch.length > 0, "Finding.redactedMatch must not be empty");
        assert(fingerprint.length == 64, "Finding.fingerprint must be a 64-char hex SHA-256 digest");
        foreach (ch; fingerprint)
        {
            assert(isHexDigit(ch), "Finding.fingerprint must contain only hex digits");
        }
    }
}

unittest
{
    import core.exception : AssertError;
    import std.exception : assertThrown;
    import std.utf : validate;

    // Basic ASCII redaction
    assert(redactSecret("") == "****");
    assert(redactSecret("abc") == "****");
    assert(redactSecret("12345678") == "****");
    assert(redactSecret("AKIAIOSFODNN7EXAMPLE") == "AKIA...LE");

    // Collision edge cases: redactSecret(raw) must never return raw
    const string stars = "****";
    assert(redactSecret(stars) != stars);
    const string dotted = "abcd...ef";
    assert(redactSecret(dotted) != dotted);

    // Multi-byte UTF-8: short by code points (> 8 bytes)
    assert(redactSecret("🔑🔑🔑") == "****");
    assert(redactSecret("日本語テスト") == "****");

    // Multi-byte UTF-8: long (> 8 code points), valid UTF-8 slicing on code-point boundaries
    const string emojiSecret = "🔑🔐🔒🔓secret🎉🚀";
    const string redactedEmoji = redactSecret(emojiSecret);
    validate(redactedEmoji);
    assert(redactedEmoji == "🔑🔐🔒🔓...🎉🚀");
    assert(redactedEmoji != emojiSecret);

    // Invalid UTF-8 bytes must not throw UTFException and must produce valid redacted UTF-8
    const string invalidUtf8 = cast(string) [
        cast(immutable(char)) 0xFF, 0xFE, 0x80, 0xC3, 0x28,
        0xA0, 0xA1, 0xE2, 0x28, 0xA1
    ];
    const string redactedInvalid = redactSecret(invalidUtf8);
    validate(redactedInvalid);
    assert(redactedInvalid != invalidUtf8);

    // Fingerprint determinism and sensitivity
    auto fp1 = computeFingerprint("config.env", 12, "PAT-001", "secret_token_value");
    auto fp2 = computeFingerprint("config.env", 12, "PAT-001", "secret_token_value");
    auto fp3 = computeFingerprint("config.env", 13, "PAT-001", "secret_token_value");
    assert(fp1 == fp2);
    assert(fp1 != fp3);
    assert(fp1.length == 64);

    // Portable path separator normalization (/ vs \, ./, redundant slashes, ..)
    auto fpPosix = computeFingerprint("deploy/prod/config.env", 5, "SEC-TOK-002", "token_1234567890");
    auto fpWin = computeFingerprint(`deploy\prod\config.env`, 5, "SEC-TOK-002", "token_1234567890");
    auto fpDot = computeFingerprint("./deploy/prod/config.env", 5, "SEC-TOK-002", "token_1234567890");
    auto fpDotWin = computeFingerprint(`.\deploy\prod\config.env`, 5, "SEC-TOK-002", "token_1234567890");
    auto fpParent = computeFingerprint("deploy/tmp/../prod//config.env", 5, "SEC-TOK-002", "token_1234567890");
    assert(fpPosix == fpWin);
    assert(fpPosix == fpDot);
    assert(fpPosix == fpDotWin);
    assert(fpPosix == fpParent);

    // Precondition contract checks on computeFingerprint
    assertThrown!AssertError(computeFingerprint("", 1, "PAT-001", "secret"));
    assertThrown!AssertError(computeFingerprint("a.env", 0, "PAT-001", "secret"));
    assertThrown!AssertError(computeFingerprint("a.env", 1, "", "secret"));
    assertThrown!AssertError(computeFingerprint("a.env", 1, "PAT-001", ""));

    // Finding invariant checks
    auto validFinding = Finding(
        "SEC-TOK-002",
        "Token detected",
        Severity.high,
        "deploy/app.env",
        10,
        redactSecret("super_secret_token_value"),
        fpPosix
    );
    assert(&validFinding);

    assertThrown!AssertError(Finding("", "Title", Severity.high, "a.env", 1, "****", fpPosix));
    assertThrown!AssertError(Finding("R-1", "Title", Severity.high, "a.env", 0, "****", fpPosix));
    assertThrown!AssertError(Finding("R-1", "Title", Severity.high, "a.env", 1, "****", "not-a-sha256"));
}
