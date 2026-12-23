module core.finding;

import std.digest.sha : sha256Of, toHexString;
import std.format : format;

enum Severity : ubyte
{
    low = 1,
    medium = 2,
    high = 3,
    critical = 4
}

string redactSecret(string secret) @safe pure
{
    if (secret.length <= 8)
    {
        return "****";
    }
    return format("%s...%s", secret[0 .. 4], secret[$ - 2 .. $]);
}

string computeFingerprint(string filePath, size_t lineNumber, string ruleId, string rawMatch) @safe pure
{
    auto payload = format("%s:%d:%s:%s", filePath, lineNumber, ruleId, rawMatch);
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
}

unittest
{
    assert(redactSecret("abc") == "****");
    assert(redactSecret("AKIAIOSFODNN7EXAMPLE") == "AKIA...LE");

    auto fp1 = computeFingerprint("config.env", 12, "PAT-001", "secret_token_value");
    auto fp2 = computeFingerprint("config.env", 12, "PAT-001", "secret_token_value");
    auto fp3 = computeFingerprint("config.env", 13, "PAT-001", "secret_token_value");
    assert(fp1 == fp2);
    assert(fp1 != fp3);
}
