module app;

import core.engine : ScanConfig, ScannerEngine;
import core.finding : Severity;
import core.interfaces : Detector;
import core.sinks : ConsoleSink, JsonSink, Sink;
import detectors.entropy : EntropyDetector;
import detectors.pattern : PatternDetector;
import std.conv : to;
import std.getopt : GetOptException, config, defaultGetoptPrinter, getopt;
import std.stdio : stderr, writeln;
import std.string : toLower;

private Severity parseSeverity(string value) @safe
{
    switch (value.toLower())
    {
        case "low": return Severity.low;
        case "medium": return Severity.medium;
        case "high": return Severity.high;
        case "critical": return Severity.critical;
        default: throw new Exception("Invalid severity: " ~ value);
    }
}

int main(string[] args)
{
    string targetPath = ".";
    string format = "text";
    string failOnStr = "high";
    ulong maxBytes = 1024 * 1024;
    bool noEntropy = false;

    try
    {
        auto helpInfo = getopt(
            args,
            config.bundling,
            "path|p", "Target file or directory to scan (default: .)", &targetPath,
            "format|f", "Output format: text or json (default: text)", &format,
            "fail-on", "Exit with code 1 at or above severity (low|medium|high|critical)", &failOnStr,
            "max-bytes", "Max file size in bytes to scan (default: 1048576)", &maxBytes,
            "no-entropy", "Disable entropy-based detection", &noEntropy
        );

        if (helpInfo.helpWanted)
        {
            defaultGetoptPrinter("secscan — modular security scanner MVP", helpInfo.options);
            return 0;
        }
    }
    catch (GetOptException ex)
    {
        stderr.writeln("Argument error: ", ex.msg);
        return 2;
    }

    Severity failOn;
    try
    {
        failOn = parseSeverity(failOnStr);
    }
    catch (Exception ex)
    {
        stderr.writeln(ex.msg);
        return 2;
    }

    ScanConfig cfg;
    cfg.targetPath = targetPath;
    cfg.maxFileBytes = maxBytes;
    cfg.failOn = failOn;

    Detector[] detectors = [PatternDetector.defaultDetector()];
    if (!noEntropy)
    {
        detectors ~= new EntropyDetector();
    }

    Sink sink;
    switch (format.toLower())
    {
        case "json":
            sink = new JsonSink();
            break;
        case "text":
            sink = new ConsoleSink();
            break;
        default:
            stderr.writeln("Unsupported format: ", format, " (use 'text' or 'json')");
            return 2;
    }

    auto engine = new ScannerEngine(cfg, detectors, [sink]);
    const auto report = engine.run();

    if (format.toLower() == "text")
    {
        writeln("---");
        writeln("Files scanned: ", report.filesScanned,
                " | Skipped: ", report.filesSkipped,
                " | Findings: ", report.findings.length);
    }

    return report.failedThreshold ? 1 : 0;
}
