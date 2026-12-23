module detectors.entropy;

import core.finding : Finding, Severity, computeFingerprint, redactSecret;
import core.interfaces : Detector, ScanTarget;
import std.algorithm : any, canFind, min;
import std.ascii : isAlphaNum;
import std.math : log2;
import std.string : lineSplitter, toLower;

struct EntropyConfig
{
    size_t minTokenLength = 20;
    size_t maxTokenLength = 256;
    double minEntropy = 4.5;
    double contextEntropyThreshold = 3.8;
    Severity baseSeverity = Severity.medium;
    Severity contextSeverity = Severity.high;
    string[] secretKeywords = [
        "secret", "token", "password", "passwd", "pwd",
        "api_key", "apikey", "access_key", "secret_key",
        "private_key", "bearer", "auth", "credential", "creds", "signing_key"
    ];
}

double shannonEntropy(string token) @safe pure nothrow @nogc
{
    if (token.length == 0)
    {
        return 0.0;
    }

    size_t[256] counts = 0;
    foreach (ubyte ch; cast(const(ubyte)[]) token)
    {
        ++counts[ch];
    }

    double entropy = 0.0;
    const double len = cast(double) token.length;

    foreach (count; counts)
    {
        if (count > 0)
        {
            const double p = (cast(double) count) / len;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

private bool hasSecretContext(string line, size_t tokenStart, const(string[]) keywords) @safe pure
{
    // Inspect the prefix before the token (up to 64 chars) so surrounding variable/key names are checked
    const size_t windowStart = tokenStart > 64 ? tokenStart - 64 : 0;
    string lowerPrefix = line[windowStart .. tokenStart].toLower();

    return keywords.any!(kw => lowerPrefix.canFind(kw));
}

private Severity escalateSeverity(Severity base, Severity boosted) @safe pure nothrow @nogc
{
    return cast(Severity) maxSeverity(cast(ubyte) base, cast(ubyte) boosted);
}

private ubyte maxSeverity(ubyte a, ubyte b) @safe pure nothrow @nogc
{
    return a >= b ? a : b;
}

final class EntropyDetector : Detector
{
    private EntropyConfig _config;

    this(EntropyConfig config = EntropyConfig.init) @safe pure
    {
        _config = config;
        if (_config.secretKeywords.length == 0)
        {
            _config.secretKeywords = EntropyConfig.init.secretKeywords;
        }
    }

    override string name() const @safe pure nothrow
    {
        return "entropy-detector";
    }

    override Finding[] detect(const ref ScanTarget target) @safe
    {
        Finding[] findings;
        size_t lineNo = 0;

        foreach (line; target.content.lineSplitter())
        {
            ++lineNo;
            foreach (cand; extractCandidateTokens(line, _config.minTokenLength, _config.maxTokenLength))
            {
                const double score = shannonEntropy(cand.token);
                const bool nearSecretKeyword = hasSecretContext(line, cand.startIdx, _config.secretKeywords);
                const double threshold = nearSecretKeyword
                    ? min(_config.minEntropy, _config.contextEntropyThreshold)
                    : _config.minEntropy;

                if (score >= threshold)
                {
                    const Severity sev = nearSecretKeyword
                        ? escalateSeverity(_config.baseSeverity, _config.contextSeverity)
                        : _config.baseSeverity;

                    const string ruleId = nearSecretKeyword ? "SEC-ENT-002" : "SEC-ENT-001";
                    const string title = nearSecretKeyword
                        ? "High-entropy token near secret keyword"
                        : "High-entropy string detected";

                    findings ~= Finding(
                        ruleId,
                        title,
                        sev,
                        target.filePath,
                        lineNo,
                        redactSecret(cand.token),
                        computeFingerprint(target.filePath, lineNo, ruleId, cand.token)
                    );
                }
            }
        }

        return findings;
    }
}

private struct TokenSpan
{
    string token;
    size_t startIdx;
}

private TokenSpan[] extractCandidateTokens(string line, size_t minLen, size_t maxLen) @safe pure
{
    TokenSpan[] tokens;
    size_t start = 0;
    bool inToken = false;

    foreach (idx, char ch; line)
    {
        const bool isTokenChar = isAlphaNum(ch) || ch == '_' || ch == '-' || ch == '+' || ch == '/' || ch == '=';

        if (isTokenChar && !inToken)
        {
            start = idx;
            inToken = true;
        }
        else if (!isTokenChar && inToken)
        {
            const size_t len = idx - start;
            if (len >= minLen && len <= maxLen)
            {
                tokens ~= TokenSpan(line[start .. idx], start);
            }
            inToken = false;
        }
    }

    if (inToken)
    {
        const size_t len = line.length - start;
        if (len >= minLen && len <= maxLen)
        {
            tokens ~= TokenSpan(line[start .. $], start);
        }
    }

    return tokens;
}

unittest
{
    auto detector = new EntropyDetector(EntropyConfig(
        16,
        128,
        4.6,
        3.8,
        Severity.medium,
        Severity.high
    ));

    // A token with moderate-high entropy (~4.1) next to "api_token" triggers at the lower context threshold
    // and gets escalated severity, whereas a standalone string below 4.6 does not.
    auto sample = ScanTarget(
        "app.env",
        "random_blob_xyz = \"aB3dE5fG7hJ9kL2mN4pQ\"\napi_token = \"aB3dE5fG7hJ9kL2mN4pQ\"\n"
    );

    auto findings = detector.detect(sample);
    assert(findings.length == 1);
    assert(findings[0].ruleId == "SEC-ENT-002");
    assert(findings[0].lineNumber == 2);
    assert(findings[0].severity == Severity.high);
}
