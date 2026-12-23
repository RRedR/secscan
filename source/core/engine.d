module core.engine;

import core.finding : Finding, Severity;
import core.interfaces : Detector, ScanTarget;
import core.sinks : Sink;
import std.algorithm : canFind, countUntil, map;
import std.array : array;
import std.file : SpanMode, dirEntries, getAttributes, getSize, isDir, isFile, readText, exists;
import std.path : baseName, buildNormalizedPath, extension, pathSplitter;
import std.string : toLower;
import core.stdcpp.array;

struct ScanConfig
{
    string targetPath = ".";
    ulong maxFileBytes = 1024 * 1024; // 1 MB default limit for MVP safety
    Severity failOn = Severity.high;
    string[] ignoreDirs = [".git", "node_modules", ".dub", "dist", "build", "target", "__pycache__"];
    string[] ignoreExtensions = [".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".tar", ".gz", ".exe", ".dll", ".so", ".dylib", ".bin"];
}

struct ScanReport
{
    size_t filesScanned;
    size_t filesSkipped;
    Finding[] findings;
    bool failedThreshold;
}

final class ScannerEngine
{
    private ScanConfig _config;
    private Detector[] _detectors;
    private Sink[] _sinks;

    this(ScanConfig config, Detector[] detectors, Sink[] sinks) @safe
    {
        _config = config;
        _detectors = detectors;
        _sinks = sinks;
    }

    ScanReport run() @safe
    {
        ScanReport report;

        try
        {
            if (!existsSafe(_config.targetPath))
            {
                return report;
            }

            if (isFileSafe(_config.targetPath))
            {
                scanSingleFile(_config.targetPath, report);
            }
            else if (isDirSafe(_config.targetPath))
            {
                foreach (entryPath; trustedDirEntriesPaths(_config.targetPath))
                {
                    if (isIgnoredPath(entryPath))
                    {
                        ++report.filesSkipped;
                        continue;
                    }

                    if (isFileSafe(entryPath))
                    {
                        scanSingleFile(entryPath, report);
                    }
                }
            }
        }
        catch (Exception)
        {
            // Handle filesystem traversal errors cleanly
        }

        foreach (sink; _sinks)
        {
            sink.flush();
        }

        return report;
    }

    string[] trustedDirEntriesPaths(string dirPath) @trusted
    {
        return dirEntries(_config.targetPath, SpanMode.breadth, false)
            .map!(entry => buildNormalizedPath(entry.name)).array;
    }

    private void scanSingleFile(string filePath, ref ScanReport report) @safe
    {
        if (isIgnoredExtension(filePath))
        {
            ++report.filesSkipped;
            return;
        }

        try
        {
            const ulong sz = getSize(filePath);
            if (sz > _config.maxFileBytes)
            {
                ++report.filesSkipped;
                return;
            }

            string content = readText(filePath);
            ++report.filesScanned;

            const auto target = ScanTarget(filePath, content);

            foreach (detector; _detectors)
            {
                auto found = detector.detect(target);
                foreach (ref f; found)
                {
                    report.findings ~= f;
                    if (cast(ubyte) f.severity >= cast(ubyte) _config.failOn)
                    {
                        report.failedThreshold = true;
                    }
                    foreach (sink; _sinks)
                    {
                        sink.emit(f);
                    }
                }
            }
        }
        catch (Exception)
        {
            // Skip unreadable or non-UTF8 binary files gracefully
            ++report.filesSkipped;
        }
    }

    private bool isIgnoredPath(string normalizedPath) const @safe
    {
        auto parts = normalizedPath.pathSplitter().array();
        foreach (part; parts)
        {
            if (_config.ignoreDirs.canFind(part))
            {
                return true;
            }
        }
        return false;
    }

    private bool isIgnoredExtension(string filePath) const @safe
    {
        const string ext = filePath.baseName().extension().toLower();
        if (ext.length == 0)
        {
            return false;
        }
        return _config.ignoreExtensions.canFind(ext);
    }
}

private bool existsSafe(string p) @safe
{
    try
    {
        return p.exists();
    }
    catch (Exception)
    {
        return false;
    }
}

private bool isFileSafe(string p) @safe
{
    try
    {
        return p.isFile();
    }
    catch (Exception)
    {
        return false;
    }
}

private bool isDirSafe(string p) @safe
{
    try
    {
        return p.isDir();
    }
    catch (Exception)
    {
        return false;
    }
}
