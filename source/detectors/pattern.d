module detectors.pattern;

import core.finding : Finding, Severity, computeFingerprint, redactSecret;
import core.interfaces : Detector, ScanTarget;
import std.regex : Regex, matchAll, regex;
import std.string : lineSplitter;

struct PatternRule
{
    string id;
    string title;
    Severity severity;
    Regex!char pattern;
}

final class PatternDetector : Detector
{
    private PatternRule[] _rules;

    this(PatternRule[] rules) @safe
    {
        _rules = rules;
    }

    static PatternDetector defaultDetector() @safe
    {
        PatternRule[] defaults = [
            PatternRule(
                "SEC-PEM-001",
                "Private key block detected",
                Severity.critical,
                regex(`-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----`)
            ),
            PatternRule(
                "SEC-TOK-002",
                "Bearer or high-privilege token assignment",
                Severity.high,
                regex(`(?i)(?:api_key|api_secret|access_token|secret_key)\s*[:=]\s*['"]?([A-Za-z0-9_\-\.\/+=]{16,})['"]?`)
            )
        ];
        return new PatternDetector(defaults);
    }

    override string name() const @safe
    {
        return "pattern-detector";
    }

    override Finding[] detect(const ref ScanTarget target) @safe
    {
        Finding[] findings;
        size_t lineNo = 0;

        foreach (line; target.content.lineSplitter())
        {
            ++lineNo;
            foreach (ref rule; _rules)
            {
                foreach (m; matchAll(line, rule.pattern))
                {
                    // Prefer capture group 1 when present so we redact the value, not just the key label
                    string matchedSecret = (m.captures.length > 1 && m.captures[1].length > 0)
                        ? m.captures[1]
                        : m.hit;

                    findings ~= Finding(
                        rule.id,
                        rule.title,
                        rule.severity,
                        target.filePath,
                        lineNo,
                        redactSecret(matchedSecret),
                        computeFingerprint(target.filePath, lineNo, rule.id, matchedSecret)
                    );
                }
            }
        }

        return findings;
    }
}

unittest
{
    auto detector = PatternDetector.defaultDetector();
    auto sample = ScanTarget(
        "deploy/.env.example",
        "APP_ENV=prod\napi_key = \"super_secret_sample_token_12345\"\n"
    );

    auto results = detector.detect(sample);
    assert(results.length == 1);
    assert(results[0].ruleId == "SEC-TOK-002");
    assert(results[0].lineNumber == 2);
    assert(results[0].severity == Severity.high);
}