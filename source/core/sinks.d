module core.sinks;

import core.finding : Finding;
import std.conv : to;
import std.json : JSONValue;
import std.stdio : File, stdout;

interface Sink
{
    void emit(const ref Finding finding) @safe;
    void flush() @safe;
}

final class ConsoleSink : Sink
{
    private File _out;

    this(File output = stdout) @safe
    {
        _out = output;
    }

    override void emit(const ref Finding finding) @safe
    {
        try
        {
            _out.writefln("[%s] %s (%s) at %s:%d — %s [fp:%s]",
                finding.severity.to!string,
                finding.title,
                finding.ruleId,
                finding.filePath,
                finding.lineNumber,
                finding.redactedMatch,
                finding.fingerprint[0 .. 8]
            );
        }
        catch (Exception)
        {
            // Keep @safe contract clean on I/O errors
        }
    }

    override void flush() @safe
    {
        try
        {
            _out.flush();
        }
        catch (Exception)
        {
        }
    }
}

final class JsonSink : Sink
{
    private File _out;
    private JSONValue[] _items;

    this(File output = stdout) @safe
    {
        _out = output;
    }

    override void emit(const ref Finding finding) @safe
    {
        JSONValue obj = JSONValue([
            "ruleId": JSONValue(finding.ruleId),
            "title": JSONValue(finding.title),
            "severity": JSONValue(finding.severity.to!string),
            "filePath": JSONValue(finding.filePath),
            "lineNumber": JSONValue(cast(long) finding.lineNumber),
            "redactedMatch": JSONValue(finding.redactedMatch),
            "fingerprint": JSONValue(finding.fingerprint)
        ]);
        _items ~= obj;
    }

    override void flush() @safe
    {
        try
        {
            JSONValue root = JSONValue([
                "findingsCount": JSONValue(cast(long) _items.length),
                "findings": JSONValue(_items)
            ]);
            _out.writeln(root.toPrettyString());
            _out.flush();
        }
        catch (Exception)
        {
        }
    }
}
